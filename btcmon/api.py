"""Клиенты REST API: mempool.space (комиссии, сводки блоков) и Esplora (сырые блоки/tx). Только stdlib.

Почему два источника: публичный mempool.space режет скорость тяжёлых ответов (~50 KB/s,
сырой блок 1.6 MB качается 30+ секунд), а Esplora (blockstream.info) отдаёт его за 1-2 секунды.
Эндпоинты /block/:hash/raw, /tx/:txid/hex, /block-height/:h, /block/:hash/txid/:i у них общие.
"""

from __future__ import annotations

import gzip
import http.client
import json
import logging
import re
import time
import urllib.error
import urllib.request
from typing import Any

from .protocols import clean_text

log = logging.getLogger(__name__)

_ORD_TIMEOUT = 10.0  # сек: ordinals.com нужен только для строки прогресса, ждать его долго нельзя
# поля страницы руны на ordinals.com (шаблон ord): <dt>mints</dt><dd>7771</dd>
_ORD_MINTS = re.compile(rb"<dt>mints</dt>\s*<dd>(\d+)</dd>")
_ORD_MINTABLE = re.compile(rb"<dt>mintable</dt>\s*<dd>(true|false)</dd>")
# имя актива задаёт его автор: без разметки Discord, упоминаний, переносов строк и одиночных суррогатов,
# не длиннее 32 знаков
_NAME_MAX = 32
_OPS_MAX = 24  # методов контракта на запись кэша: state.json не должен пухнуть


def clean_name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return clean_text(value, _NAME_MAX) or None


class ApiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class MempoolAPI:
    def __init__(
        self,
        base_url: str = "https://mempool.space/api",
        raw_base_url: str | None = "https://blockstream.info/api",
        timeout: float = 30.0,
        min_interval: float = 0.3,
        max_retries: int = 5,
        user_agent: str = "btc-monik/1.0",
        ord_base_url: str | None = "https://ordinals.com",
        alkanes_api_url: str | None = "https://api.alkanode.com/rpc",
    ) -> None:
        self.base = base_url.rstrip("/")
        self.raw_base = raw_base_url.rstrip("/") if raw_base_url else None
        self.ord_base = ord_base_url.rstrip("/") if ord_base_url else None
        self.alkanes_api = alkanes_api_url or None
        self.timeout = timeout
        self.min_interval = min_interval
        self.max_retries = max_retries
        self.user_agent = user_agent
        self._last_request = 0.0

    # --- транспорт ------------------------------------------------------------------------------

    def _get(
        self, path: str, base: str | None = None, retries: int | None = None,
        accept: str | None = None, timeout: float | None = None,
    ) -> bytes:
        url = f"{base or self.base}{path}"
        retries = retries or self.max_retries
        delay = 2.0
        last_error = ""
        for attempt in range(1, retries + 1):
            # публичный API банит за частые запросы — держим паузу между любыми запросами
            wait = self.min_interval - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()
            headers = {"User-Agent": self.user_agent, "Accept-Encoding": "gzip"}
            if accept:
                headers["Accept"] = accept
            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                    data = resp.read()
                    if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                        data = gzip.decompress(data)
                    return data
            except urllib.error.HTTPError as e:
                if 400 <= e.code < 500 and e.code != 429:
                    raise ApiError(f"HTTP {e.code} {url}", status=e.code) from e
                retry_after = _retry_after_seconds(e.headers.get("Retry-After"))
                last_error = f"HTTP {e.code}"
                sleep_for = max(delay, retry_after or 0.0)
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException, OSError) as e:
                last_error = f"{type(e).__name__}: {e}"
                sleep_for = delay
            if attempt == retries:
                break
            log.warning("GET %s: %s, повтор %d/%d через %.0fs", url, last_error, attempt, retries, sleep_for)
            time.sleep(sleep_for)
            delay = min(delay * 2, 60.0)
        raise ApiError(f"GET {url} не удался: {last_error}")

    def _get_raw(self, path: str) -> bytes:
        """Тяжёлые/сырые данные: сперва быстрый Esplora, при сбое — основной API."""
        if self.raw_base:
            try:
                return self._get(path, base=self.raw_base, retries=2)
            except ApiError as e:
                # 404 — норма: свежей tx/блока у Esplora может ещё не быть
                log.log(logging.DEBUG if e.status == 404 else logging.WARNING,
                        "сырой источник: %s — беру с основного API", e)
        return self._get(path)

    def _json(self, path: str) -> Any:
        data = self._get(path)
        try:
            return json.loads(data)
        except ValueError as e:
            raise ApiError(f"не JSON от {path}: {data[:120]!r}") from e

    def _text(self, path: str) -> str:
        return self._get(path).decode("utf-8", "replace").strip()

    # --- эндпоинты ------------------------------------------------------------------------------

    def tip_hash(self) -> str:
        return self._text("/blocks/tip/hash")

    def tip_height(self) -> int:
        return int(self._text("/blocks/tip/height"))

    def block_hash(self, height: int) -> str:
        return self._text(f"/block-height/{height}")

    def block(self, block_hash: str) -> dict:
        """Заголовок + extras (pool, medianFee, feeRange, totalFees)."""
        return self._json(f"/v1/block/{block_hash}")

    def block_raw(self, block_hash: str) -> bytes:
        return self._get_raw(f"/block/{block_hash}/raw")

    def block_summary(self, block_hash: str) -> list[dict]:
        """Комиссии по каждой tx блока: [{txid, fee, vsize, value, rate, flags}]."""
        return self._json(f"/v1/block/{block_hash}/summary")

    def block_txid(self, block_hash: str, index: int) -> str:
        return self._get_raw(f"/block/{block_hash}/txid/{index}").decode().strip()

    def tx_hex(self, txid: str) -> str:
        return self._get_raw(f"/tx/{txid}/hex").decode().strip()

    def mempool(self) -> dict:
        return self._json("/mempool")

    def mempool_blocks(self) -> list[dict]:
        return self._json("/v1/fees/mempool-blocks")

    def recommended_fees(self) -> dict:
        return self._json("/v1/fees/recommended")

    def mempool_recent(self) -> list[dict]:
        return self._json("/mempool/recent")


    # --- ordinals.com: прогресс минта рун ---------------------------------------------------------

    def rune_status(self, rune_id: str) -> dict:
        """Сколько раз заминчена руна (block:tx) — со страницы руны на ordinals.com.

        Читаем HTML, а не JSON: узлы с выключенным JSON API отвечают 406 «JSON API disabled», и таких
        становилось всё больше (замер с сервера 2026-12-22: 14 ответов из 14), а страница открывается всегда.
        Не повторяем: короткий таймаут, ответ нужен только строке прогресса.
        """
        if not self.ord_base:
            raise ApiError("ordinals.com выключен в настройках")
        data = self._get(f"/rune/{rune_id}", base=self.ord_base, retries=1, accept="text/html", timeout=_ORD_TIMEOUT)
        mints, mintable = _ORD_MINTS.search(data), _ORD_MINTABLE.search(data)
        if mints is None or mintable is None:  # сменилась вёрстка или пришла заглушка — лучше без прогресса, чем с нулём
            raise ApiError(f"ordinals.com: неожиданный ответ по руне {rune_id}: {data[:120]!r}")
        return {"mints": int(mints[1]), "mintable": mintable[1] == b"true"}

    # --- Espo (api.alkanode.com): имена Alkanes -------------------------------------------------

    def _post_json(self, url: str, payload: dict, timeout: float) -> Any:
        """Один POST с JSON (JSON-RPC стороннего индексатора) без повторов: имя подождёт до следующего раза."""
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST", headers={
            "User-Agent": self.user_agent, "Content-Type": "application/json", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
        except urllib.error.HTTPError as e:
            raise ApiError(f"HTTP {e.code} {url}", status=e.code) from e
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException, OSError) as e:
            raise ApiError(f"POST {url} не удался: {type(e).__name__}: {e}") from e
        try:
            return json.loads(data)
        except ValueError as e:
            raise ApiError(f"не JSON от {url}: {data[:120]!r}") from e

    def alkane_info(self, alkane_id: str) -> dict | None:
        """Имя, символ и методы контракта Alkanes (block:tx) из индексатора Espo; None — такого нет."""
        if not self.alkanes_api:
            raise ApiError("API имён Alkanes выключен в настройках")
        j = self._post_json(self.alkanes_api, {"jsonrpc": "2.0", "id": 1, "method": "essentials.get_alkane_info",
                                               "params": {"alkane": alkane_id}}, _ORD_TIMEOUT)
        r = j.get("result") if isinstance(j, dict) else None
        if not isinstance(r, dict):
            raise ApiError(f"Espo: неожиданный ответ по {alkane_id}")
        if not r.get("ok"):
            if r.get("error") == "not_found":
                return None
            raise ApiError(f"Espo: ошибка {r.get('error')!r} по {alkane_id}")
        # схема Espo может смениться: не словарь на любом уровне — просто без методов, имя остаётся
        insp = r.get("inspection")
        meta = insp.get("metadata") if isinstance(insp, dict) else None
        methods = meta.get("methods") if isinstance(meta, dict) else None
        ops: dict[int, str] = {}
        for m in methods if isinstance(methods, list) else []:
            try:
                opcode, name = int(m["opcode"]), clean_name(m["name"])
            except (KeyError, TypeError, ValueError):
                continue
            if name and len(ops) < _OPS_MAX:
                ops[opcode] = name
        return {"name": clean_name(r.get("name")), "symbol": clean_name(r.get("symbol")), "ops": ops}


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None
