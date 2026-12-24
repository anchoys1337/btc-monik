"""Поток мемпула mempool.space по WebSocket (track-mempool): каждая новая tx целиком — с witness и prevout.

Фоновый поток классифицирует tx тем же classify, что и блоки, и пишет в окно последних N минут.
Основной цикл читает окно: что минтят прямо сейчас, сколько различных плательщиков (настоящие уникальные
минтеры — у блока их не видно, prevout там нет), по какой ставке. Пакет websockets необязательный.
"""

from __future__ import annotations

import json
import logging
import statistics
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Callable

from .chain import Tx, TxIn, TxOut
from .classify import classify

log = logging.getLogger(__name__)

try:  # необязательная зависимость: без неё v2 работает, поток выключен
    from websockets.sync.client import connect as _ws_connect
except ImportError:  # pragma: no cover — проверяется руками без пакета
    _ws_connect = None

_SILENCE_SEC = 180  # сервер молчит дольше — соединение считаем мёртвым и переподключаемся
_BACKOFF_MIN, _BACKOFF_MAX = 5.0, 60.0


@dataclass(slots=True)
class StreamEntry:
    ts: float
    key: str
    label: str
    category: str
    payer: str | None
    rate: float | None


@dataclass(slots=True)
class KeyStats:
    key: str
    label: str
    category: str
    count: int
    payers: int
    top_share: float  # доля tx от самого частого плательщика
    median_rate: float | None
    first_seen: float


def esplora_to_tx(j: dict) -> Tx:
    """Esplora JSON (REST /tx и поток WS mempool.space) → Tx, как после разбора сырых байт."""
    vin = []
    for i in j["vin"]:
        if i.get("is_coinbase"):
            prev, vout = bytes(32), 0xFFFFFFFF
        else:
            prev, vout = bytes.fromhex(i["txid"])[::-1], int(i["vout"])
        vin.append(TxIn(prev, vout, bytes.fromhex(i.get("scriptsig") or ""), int(i["sequence"]),
                        [bytes.fromhex(w) for w in i.get("witness") or []]))
    vout = [TxOut(int(o["value"]), bytes.fromhex(o["scriptpubkey"])) for o in j["vout"]]
    return Tx(j["txid"], int(j["version"]), vin, vout, int(j["locktime"]), int(j["weight"]))


def payer(j: dict) -> str | None:
    """Кто платит: адрес prevout первого входа (у блока его нет — только в потоке)."""
    vin = j.get("vin") or []
    prevout = (vin[0].get("prevout") or {}) if vin else {}
    return prevout.get("scriptpubkey_address") or prevout.get("scriptpubkey") or None


def make_entry(j: dict, height: int, now: float) -> StreamEntry:
    tx = esplora_to_tx(j)
    info = classify(tx, height)
    rate = j.get("effectiveFeePerVsize") or j.get("feePerVsize")
    if rate is None and j.get("fee") is not None and tx.vsize:
        rate = j["fee"] / tx.vsize
    return StreamEntry(now, info.key, info.label, info.category, payer(j), float(rate) if rate is not None else None)


class MempoolWindow:
    """Окно последних window_sec секунд потока. Пишет поток WS, читает основной цикл — всё под замком."""

    def __init__(self, window_sec: float) -> None:
        self.window_sec = window_sec
        self._entries: deque[StreamEntry] = deque()
        self._seen: dict[str, list[float]] = {}  # ключ → [начало непрерывной активности, последнее появление]
        self._lock = threading.Lock()

    def add(self, e: StreamEntry) -> None:
        with self._lock:
            self._entries.append(e)
            span = self._seen.get(e.key)
            if span is None or e.ts - span[1] > self.window_sec:
                self._seen[e.key] = [e.ts, e.ts]  # пауза дольше окна — новая волна, «с какого времени» заново
            else:
                span[1] = max(span[1], e.ts)
            self._prune(e.ts)

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_sec
        while self._entries and self._entries[0].ts < cutoff:
            self._entries.popleft()
        if len(self._seen) > 2 * len(self._entries) + 1000:  # забываем давно молчащие ключи
            self._seen = {k: v for k, v in self._seen.items() if v[1] >= cutoff}

    def _live(self, now: float) -> list[StreamEntry]:
        cutoff = now - self.window_sec
        return [e for e in self._entries if e.ts >= cutoff]

    def stats(self, now: float) -> dict[str, KeyStats]:
        with self._lock:
            live = self._live(now)
            seen = dict(self._seen)
        groups: dict[str, list[StreamEntry]] = {}
        for e in live:
            groups.setdefault(e.key, []).append(e)
        out = {}
        for key, es in groups.items():
            payers = Counter(e.payer for e in es if e.payer)
            rates = [e.rate for e in es if e.rate is not None]
            out[key] = KeyStats(
                key, es[-1].label, es[-1].category, len(es), len(payers),
                payers.most_common(1)[0][1] / len(es) if payers else 0.0,
                statistics.median(rates) if rates else None,
                seen.get(key, [es[0].ts])[0],
            )
        return out

    def first_seen(self, key: str) -> float | None:
        """С какого момента ключ идёт в мемпуле без пауз дольше окна; None — сейчас его там нет."""
        with self._lock:
            span = self._seen.get(key)
            if span is None:
                return None
            latest = self._entries[-1].ts if self._entries else span[1]  # часы потока, а не стенные
            return span[0] if latest - span[1] <= self.window_sec else None

    def median_rate(self, now: float) -> float | None:
        with self._lock:
            rates = [e.rate for e in self._live(now) if e.rate is not None]
        return statistics.median(rates) if rates else None

    def top_labels(self, now: float, n: int = 5) -> list[tuple[str, str, int]]:
        """Что заходит в мемпул: [(ключ, подпись, tx)] по убыванию."""
        with self._lock:
            live = self._live(now)
        counts = Counter(e.key for e in live)
        labels = {e.key: e.label for e in live}
        return [(k, labels[k], c) for k, c in counts.most_common(n)]


class MempoolStream:
    """Фоновый поток: WS → классификация → окно. Переподключается сам, пауза 5 → 60 с."""

    def __init__(self, url: str, window: MempoolWindow, height_fn: Callable[[], int],
                 user_agent: str = "btc-monik/2.0 (mempool stream)") -> None:
        self.url = url
        self.window = window
        self.height_fn = height_fn
        self.user_agent = user_agent
        self.connected = False
        self.last_msg = 0.0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="mempool-stream", daemon=True)

    @staticmethod
    def available() -> bool:
        return _ws_connect is not None

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    @property
    def alive(self) -> bool:
        return self.connected and time.time() - self.last_msg < _SILENCE_SEC

    def handle(self, raw: str | bytes) -> int:
        """Разобрать сообщение WS; сколько tx легло в окно. Битое сообщение или tx пропускаем, не падаем."""
        try:
            d = json.loads(raw)
        except ValueError:
            return 0
        added = (d.get("mempool-transactions") or {}).get("added") if isinstance(d, dict) else None
        if not isinstance(added, list):
            return 0
        height, now, n = self.height_fn(), time.time(), 0
        for j in added:
            try:
                entry = make_entry(j, height, now)
            except Exception as e:  # чужие данные: одна кривая tx не должна останавливать поток
                log.debug("поток мемпула: пропускаю tx: %r", e)
                continue
            self.window.add(entry)
            n += 1
        return n

    def _run(self) -> None:
        backoff = _BACKOFF_MIN
        while not self._stop.is_set():
            try:
                # ping_timeout=None: пинги идут (связь не простаивает), но без разрыва по задержке — после тяжёлого
                # блока разбор отстаёт и понг приходит позже 20 с (замер: 1011 после 979073, 6780 tx);
                # мёртвую связь ловит своё «молчание _SILENCE_SEC»
                with _ws_connect(self.url, max_size=None, open_timeout=15, ping_timeout=None,
                                 user_agent_header=self.user_agent) as ws:
                    ws.send(json.dumps({"track-mempool": True}))
                    self.connected, self.last_msg = True, time.time()
                    log.info("поток мемпула: подключён к %s", self.url)
                    backoff = _BACKOFF_MIN
                    while not self._stop.is_set():
                        try:
                            msg = ws.recv(timeout=30)
                        except TimeoutError:
                            if time.time() - self.last_msg > _SILENCE_SEC:
                                raise ConnectionError(f"сервер молчит {_SILENCE_SEC} с") from None
                            continue
                        self.last_msg = time.time()
                        self.handle(msg)
            except Exception as e:  # сеть, протокол, что угодно — поток не умирает, а переподключается
                log.warning("поток мемпула: %s — переподключение через %.0f с", e, backoff)
            finally:
                self.connected = False
            self._stop.wait(backoff)
            backoff = min(_BACKOFF_MAX, backoff * 2)
