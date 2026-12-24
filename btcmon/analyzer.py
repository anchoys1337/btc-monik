"""Анализ блока: из чего состоит, кто платит комиссии, какие шаблоны и адреса доминируют."""

from __future__ import annotations

import logging
import statistics
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable

from .api import ApiError, MempoolAPI
from .chain import ParseError, Tx, TxOut, describe_script, parse_block, parse_tx, script_type
from . import pq
from .classify import (
    ALKANES_OPCODES, CATEGORY_LABELS, GENERIC_CATEGORIES, KNOWN_ALKANES, TxInfo, classify, mark_post_quantum,
)
from .protocols import (
    GENESIS_RUNES, GENESIS_TERMS, RUNES_ACTIVATION_HEIGHT, find_runestone, reserved_rune, rune_name, rune_symbol,
)

log = logging.getLogger(__name__)

RUNE_CACHE_LIMIT = 5000
RUNE_CACHE_VERSION = 2  # v1: только имя и символ; v2: ещё высота этчинга и условия минта
ALKANE_CACHE_LIMIT = 2000
ESPO_PAUSE_SEC = 300.0  # после отказа Espo не трогаем: имя подождёт, а цикл не должен ждать таймаутов
# на блок: сколько родительских tx скачать, чтобы назвать схему у трат голых PQ-замков (флаг mempool).
# Родители кэшируются, так что пачка трат замков одного родителя стоит один запрос
PQ_PREVOUT_LOOKUPS = 10


@dataclass(slots=True)
class Bucket:
    label: str
    category: str = ""
    count: int = 0
    vsize: float = 0.0
    fees: int = 0
    rates: list[float] = field(default_factory=list)
    example: str | None = None
    recipients: Counter = field(default_factory=Counter)
    generic: int = 0  # для отпечатков: сколько tx из "обычных" категорий (не протоколы)

    def add(self, info: TxInfo, fee: int | None, rate: float | None) -> None:
        self.count += 1
        self.vsize += info.vsize
        if fee is not None:
            self.fees += fee
        if rate is not None:
            self.rates.append(rate)
        if self.example is None:
            self.example = info.txid

    @property
    def median_rate(self) -> float | None:
        return statistics.median(self.rates) if self.rates else None

    def top_recipient(self) -> tuple[str, int] | None:
        if not self.recipients:
            return None
        script, cnt = self.recipients.most_common(1)[0]
        return describe_script(script), cnt

    @property
    def wallets(self) -> int:
        """Различных получателей: толпа минтеров или один бот (сдача тоже получатель — это эвристика)."""
        return len(self.recipients)

    @property
    def top_share(self) -> float:
        """Доля tx актива, платящих главному получателю."""
        if not self.recipients or not self.count:
            return 0.0
        return self.recipients.most_common(1)[0][1] / self.count


@dataclass(slots=True)
class SwapTx:
    txid: str
    key: str
    label: str
    value: int  # vout[0], сат
    rate: float | None


@dataclass(slots=True)
class PostQuantumTx:
    txid: str
    scheme: str  # pqb-v1 / pqb / qsb / binohash / pqsb / unknown
    role: str  # spend — тратит замок, lock — создаёт голый замок
    vsize: float
    rate: float | None
    recipient: str | None = None  # куда ушли деньги: по нему PQ-транзы одного участника собираются в группу
    amount: int = 0  # сат на этот выход
    parent: str | None = None  # у траты — tx, создавшая замок; у создания — откуда оплачено (см. pq_parent)

    @property
    def label(self) -> str:
        return pq.label(self.scheme, self.role)


def pq_destination(tx: Tx) -> tuple[str | None, int]:
    """Главный выход PQ-транзакции: самый крупный, не OP_RETURN и не сам замок.

    У траты это адрес, куда сгребают монеты, у создания замка — сдача. Замок без сдачи → (None, 0).
    Якорь P2A одинаков у всех tx — получателем он склеил бы разных людей в одного участника.
    """
    best: TxOut | None = None
    for out in tx.vout:
        if script_type(out.script) in ("op_return", "p2a") or pq.script_scheme(out.script):
            continue
        if best is None or out.value > best.value:
            best = out
    return (describe_script(best.script), best.value) if best else (None, 0)


def pq_parent(tx: Tx, role: str, lock_input: int | None = None) -> str | None:
    """Из какой tx растёт PQ-транзакция: у траты — родитель входа с замком (там замок создан),
    у создания замка — родитель первого входа (откуда оплачено). lock_input — вход, найденный по prevout."""
    if not tx.vin:
        return None
    i = 0
    if role == "spend":
        if lock_input is None:  # замок, раскрытый в самой трате (P2WSH, P2SH, tapscript)
            lock_input = next((k for k, txin in enumerate(tx.vin) if pq.input_scheme(txin)), None)
        if lock_input is None:  # голый замок, родителя не скачали: у такого входа нет witness
            lock_input = next((k for k, txin in enumerate(tx.vin) if not txin.witness), 0)
        i = lock_input
    return tx.vin[i].prev_txid[::-1].hex()


class _LockLookup:
    """Схемы голых PQ-замков, которые тратят tx блока: скрипт замка лежит в выходе родительской tx.

    Родители кэшируются на блок, лимит — на запросы к API, а не на tx: пачка трат замков, нарезанных
    одной транзакцией, называется целиком за один запрос.
    """

    def __init__(self, api: MempoolAPI, budget: int) -> None:
        self.api = api
        self.budget = budget
        self.parents: dict[str, Tx | None] = {}

    def scheme(self, tx: Tx) -> tuple[str, int | None]:
        """(схема, номер входа с замком); ("unknown", None) — не нашли или кончился лимит."""
        for i, txin in enumerate(tx.vin[:3]):
            if txin.is_coinbase or txin.witness:
                continue  # у голого замка нет witness — только scriptSig
            prev = self._parent(txin.prev_txid[::-1].hex())
            if prev and txin.prev_vout < len(prev.vout) and (found := pq.script_scheme(prev.vout[txin.prev_vout].script)):
                return found, i
        return "unknown", None

    def _parent(self, txid: str) -> Tx | None:
        if txid not in self.parents:
            if self.budget <= 0:
                return None
            self.budget -= 1
            try:
                self.parents[txid] = parse_tx(bytes.fromhex(self.api.tx_hex(txid)))[0]
            except (ApiError, ParseError, ValueError) as e:
                log.warning("родительская tx %s пост-квантовой траты: %s", txid, e)
                self.parents[txid] = None  # второй раз за блок не спрашиваем — лимит не тратим на сбойный
        return self.parents[txid]


@dataclass
class BlockReport:
    height: int
    hash: str
    timestamp: int
    pool: str
    tx_count: int  # без coinbase
    vsize: float
    fees: int
    has_fees: bool
    median_rate: float | None
    inscriptions: int
    categories: dict[str, Bucket]
    items: dict[str, Bucket]
    patterns: dict[str, Bucket]
    recipients: list[tuple[bytes, int]]  # (scriptPubKey, в скольких tx встречается)
    post_quantum: list[PostQuantumTx] = field(default_factory=list)
    swaps: list[SwapTx] = field(default_factory=list)
    brc20: list[dict] = field(default_factory=list)  # BRC-20 deploy/mint по порядку tx — для книги прогресса

    def count_share(self, b: Bucket) -> float:
        return b.count / self.tx_count if self.tx_count else 0.0

    def vsize_share(self, b: Bucket) -> float:
        return b.vsize / self.vsize if self.vsize else 0.0

    def fee_share(self, b: Bucket) -> float:
        return b.fees / self.fees if self.fees else 0.0

    def top_items(self, n: int = 10, protocol_only: bool = False) -> list[tuple[str, Bucket]]:
        rows = [
            (k, b) for k, b in self.items.items()
            if not (protocol_only and b.category in GENERIC_CATEGORIES)
        ]
        rows.sort(key=lambda kv: kv[1].count, reverse=True)
        return rows[:n]

    def top_patterns(self, n: int = 10) -> list[tuple[str, Bucket]]:
        return sorted(self.patterns.items(), key=lambda kv: kv[1].count, reverse=True)[:n]

    def to_log(self, min_item_txs: int = 10) -> dict:
        return {
            "height": self.height,
            "hash": self.hash,
            "time": self.timestamp,
            "pool": self.pool,
            "tx": self.tx_count,
            "vsize": round(self.vsize),
            "fees": self.fees,
            "median_rate": self.median_rate,
            "inscriptions": self.inscriptions,
            "categories": {
                c: {"tx": b.count, "vsize": round(b.vsize), "fees": b.fees, "median_rate": b.median_rate}
                for c, b in self.categories.items()
            },
            "top_items": [
                {"key": k, "label": b.label, "tx": b.count, "vsize": round(b.vsize), "fees": b.fees,
                 "median_rate": b.median_rate, "example": b.example}
                for k, b in self.top_items(15)
            ],
            # все протокольные активы от min_item_txs: по логу видно, что росло, пока не стало алертом
            "items": [
                {"key": k, "label": b.label, "tx": b.count, "wallets": b.wallets, "top_share": round(b.top_share, 3),
                 "fee_x": round(b.median_rate / self.median_rate, 2) if b.median_rate and self.median_rate else None,
                 "median_rate": b.median_rate}
                for k, b in self.top_items(len(self.items), protocol_only=True) if b.count >= min_item_txs
            ],
            "top_patterns": [{"fp": k, "tx": b.count, "generic": b.generic} for k, b in self.top_patterns(5)],
            "top_recipients": [(describe_script(s), c) for s, c in self.recipients[:5]],
            "post_quantum": [
                {"txid": p.txid, "scheme": p.scheme, "role": p.role, "to": p.recipient} for p in self.post_quantum
            ],
        }


class RuneResolver:
    """rune id (block:tx) → имя и условия минта. Берём etching-транзакцию через API и декодируем сами;
    кэш вечный. Запись v2 хранит и условия (кап, сумма, окно) — для прогресса минта."""

    def __init__(self, api: MempoolAPI, cache: dict[str, dict]) -> None:
        self.api = api
        self.cache = cache

    def resolve(self, block: int, tx: int) -> str | None:
        entry = self._entry(block, tx, need_terms=False)
        return entry.get("name") if entry else None

    def info(self, block: int, tx: int) -> dict | None:
        """Имя, символ, высота этчинга и условия минта; None — руна неизвестна или API недоступен."""
        entry = self._entry(block, tx, need_terms=True)
        return entry if entry and entry.get("name") else None

    def _entry(self, block: int, tx: int, need_terms: bool) -> dict | None:
        key = f"{block}:{tx}"
        cached = self.cache.get(key)
        # запись v1 (только имя) годится для подписи, за условиями — заново к etching-транзакции
        if cached is not None and (not need_terms or cached.get("v") == RUNE_CACHE_VERSION or not cached.get("name")):
            return cached
        if (block, tx) in GENESIS_RUNES:
            name, symbol = GENESIS_RUNES[(block, tx)]
            return self._put(key, {"v": RUNE_CACHE_VERSION, "name": name, "symbol": symbol, "block": block,
                                   **GENESIS_TERMS[(block, tx)]})
        if block < RUNES_ACTIVATION_HEIGHT:
            return self._put(key, {"name": None})
        try:
            block_hash = self.api.block_hash(block)
            txid = self.api.block_txid(block_hash, tx)
            etching_tx, _ = parse_tx(bytes.fromhex(self.api.tx_hex(txid)))
        except ApiError as e:
            if e.status == 404:  # минт несуществующей руны (мусорный id) — запоминаем, чтобы не долбить API
                return self._put(key, {"name": None})
            log.warning("не удалось получить etching руны %s: %s", key, e)
            return None  # сетевые сбои не кэшируем — попробуем в следующем блоке
        except (ParseError, ValueError) as e:
            log.warning("битая etching-транзакция руны %s: %s", key, e)
            return self._put(key, {"name": None})
        rs = find_runestone(etching_tx)
        if rs is None or not rs.etching:
            return self._put(key, {"name": None})
        rune = rs.rune if rs.rune is not None else reserved_rune(block, tx)
        return self._put(key, {
            "v": RUNE_CACHE_VERSION, "name": rune_name(rune, rs.spacers), "symbol": rune_symbol(rs.symbol),
            "block": block, "div": rs.divisibility, "premine": rs.premine, "terms": rs.terms, "cap": rs.cap,
            "amount": rs.amount, "hs": rs.height_start, "he": rs.height_end, "os": rs.offset_start,
            "oe": rs.offset_end, "turbo": rs.turbo,
        })

    def _put(self, key: str, value: dict) -> dict:
        self.cache.pop(key, None)  # обновлённая запись — в конец: вытесняются самые старые
        self.cache[key] = value
        while len(self.cache) > RUNE_CACHE_LIMIT:
            self.cache.pop(next(iter(self.cache)))
        return value


class AlkaneNamer:
    """Alkanes id (block:tx) → имя и методы контракта (индексатор Espo); кэш вечный — имена не меняются."""

    def __init__(self, api: MempoolAPI, cache: dict[str, dict], clock: Callable[[], float] = time.monotonic) -> None:
        self.api = api
        self.cache = cache
        self.clock = clock
        self._retry_at = 0.0

    def info(self, block: int, tx: int) -> dict | None:
        key = f"{block}:{tx}"
        if key not in self.cache:
            if self.clock() < self._retry_at:
                return None
            try:
                info = self.api.alkane_info(key)
            except ApiError as e:
                log.warning("имя Alkanes %s: Espo не ответил (%s) — пауза %.0f с", key, e, ESPO_PAUSE_SEC)
                self._retry_at = self.clock() + ESPO_PAUSE_SEC
                return None
            except Exception:  # подпись необязательна: любой сбой — без имени, а не застрявший блок и опрос
                log.exception("имя Alkanes %s: сбой разбора ответа Espo — пауза %.0f с", key, ESPO_PAUSE_SEC)
                self._retry_at = self.clock() + ESPO_PAUSE_SEC
                return None
            # ключи методов — строки: кэш живёт в state.json, а JSON знает только строковые ключи
            self.cache[key] = {"name": info["name"], "symbol": info["symbol"],
                               "ops": {str(k): v for k, v in info["ops"].items()}} if info else {"name": None}
            while len(self.cache) > ALKANE_CACHE_LIMIT:
                self.cache.pop(next(iter(self.cache)))
        entry = self.cache[key]
        return entry if entry.get("name") or entry.get("symbol") or entry.get("ops") else None

    def label(self, block: int, tx: int, opcode: int) -> str | None:
        """«Alkanes ИМЯ метод (block:tx)»; None — назвать нечем, подпись остаётся как есть."""
        info = self.info(block, tx)
        if info is None:
            return None
        name = info.get("name") or info.get("symbol")
        op = ALKANES_OPCODES.get(opcode) or (info.get("ops") or {}).get(str(opcode))
        if name:
            return f"Alkanes {name} {op or f'op{opcode}'} ({block}:{tx})"
        return f"Alkanes {block}:{tx} {op}" if op else None


def _alkane_call(key: str) -> tuple[int, int, int] | None:
    """alkanes:block:tx:opcode → числа; агрегаты (alkanes:transfer, alkanes:deploy) — None."""
    parts = key.split(":")
    if len(parts) != 4 or parts[0] != "alkanes" or not all(p.isdigit() for p in parts[1:]):
        return None
    return int(parts[1]), int(parts[2]), int(parts[3])


class Analyzer:
    def __init__(
        self, api: MempoolAPI, rune_cache: dict[str, dict], resolve_rune_names: int = 8,
        alkane_cache: dict[str, dict] | None = None, name_alkanes: bool = True,
    ) -> None:
        self.api = api
        self.runes = RuneResolver(api, rune_cache)
        self.resolve_rune_names = resolve_rune_names  # сколько рун и контрактов Alkanes на блок называть
        self.alkanes = AlkaneNamer(api, alkane_cache if alkane_cache is not None else {}) if name_alkanes else None

    def analyze(self, height: int | None = None, block_hash: str | None = None) -> BlockReport:
        if block_hash is None:
            if height is None:
                raise ValueError("нужна высота или хэш блока")
            block_hash = self.api.block_hash(height)
        meta = self.api.block(block_hash)
        txs = parse_block(self.api.block_raw(block_hash))
        try:
            summary = self.api.block_summary(block_hash)
        except ApiError as e:
            log.warning("нет per-tx комиссий для блока %s: %s", block_hash, e)
            summary = []
        rows = [s for s in summary if isinstance(s, dict) and "txid" in s]
        fee_map = {s["txid"]: (s.get("fee"), s.get("rate")) for s in rows}
        # mempool помечает и трату голого пост-квантового замка, которую по самой tx не видно (скрипт в prevout)
        pq_flagged = {s["txid"] for s in rows if isinstance(s.get("flags"), int) and s["flags"] & pq.MEMPOOL_FLAG}
        return self.build_report(meta, txs, fee_map, pq_flagged)

    def build_report(
        self, meta: dict, txs: list[Tx], fee_map: dict[str, tuple], pq_flagged: set[str] | None = None,
    ) -> BlockReport:
        height = int(meta["height"])
        categories: dict[str, Bucket] = {}
        items: dict[str, Bucket] = {}
        patterns: dict[str, Bucket] = {}
        recipients: Counter = Counter()
        total_vsize = 0.0
        total_fees = 0
        rates: list[float] = []
        inscriptions = 0
        n = 0
        post_quantum: list[PostQuantumTx] = []
        swaps: list[SwapTx] = []
        brc20: list[dict] = []
        locks = _LockLookup(self.api, PQ_PREVOUT_LOOKUPS)

        for tx in txs:
            if tx.is_coinbase:
                continue
            info = classify(tx, height)
            lock_input = None
            if info.pq is None and pq_flagged and info.txid in pq_flagged:
                scheme, lock_input = locks.scheme(tx)
                mark_post_quantum(info, scheme, "spend")
            fee, rate = fee_map.get(info.txid, (None, None))
            if rate is None and fee is not None and info.vsize:
                rate = fee / info.vsize
            if info.pq is not None:
                recipient, amount = pq_destination(tx)
                parent = pq_parent(tx, info.pq[1], lock_input)
                post_quantum.append(PostQuantumTx(info.txid, *info.pq, info.vsize, rate, recipient, amount, parent))
            if info.category == "swaps":
                swaps.append(SwapTx(info.txid, info.key, info.label, info.swap_value, rate))
            if info.brc20 is not None:
                brc20.append(info.brc20)
            n += 1
            total_vsize += info.vsize
            if fee is not None:
                total_fees += fee
            if rate is not None:
                rates.append(rate)
            inscriptions += info.inscriptions

            cat = categories.get(info.category)
            if cat is None:
                cat = categories[info.category] = Bucket(CATEGORY_LABELS.get(info.category, info.category), info.category)
            cat.add(info, fee, rate)

            item = items.get(info.key)
            if item is None:
                item = items[info.key] = Bucket(info.label, info.category)
            item.add(info, fee, rate)
            if info.category not in GENERIC_CATEGORIES:
                item.recipients.update(info.recipients)  # у "обычных платежей" это бесполезная простыня

            pat = patterns.get(info.fingerprint)
            if pat is None:
                pat = patterns[info.fingerprint] = Bucket(info.fingerprint, info.category)
            pat.add(info, fee, rate)
            pat.recipients.update(info.recipients)
            if info.category in GENERIC_CATEGORIES:
                pat.generic += 1

            recipients.update(info.recipients)

        report = BlockReport(
            height=height,
            hash=meta.get("id", ""),
            timestamp=int(meta.get("timestamp", 0)),
            pool=((meta.get("extras") or {}).get("pool") or {}).get("name", "?"),
            tx_count=n,
            vsize=total_vsize,
            fees=total_fees,
            has_fees=bool(fee_map),
            median_rate=statistics.median(rates) if rates else None,
            inscriptions=inscriptions,
            categories=categories,
            items=items,
            patterns=patterns,
            recipients=recipients.most_common(10),
            post_quantum=post_quantum,
            swaps=swaps,
            brc20=brc20,
        )
        self._name_runes(report)
        self._name_alkanes(report)
        return report

    def sample_mempool(self, height: int, n: int = 10) -> list[tuple[str, int]]:
        """Что прямо сейчас заходит в мемпул: классифицируем последние N входящих tx."""
        try:
            recent = self.api.mempool_recent()[:n]
        except ApiError as e:
            log.warning("выборка мемпула: %s", e)
            return []
        labels: Counter = Counter()
        for entry in recent:
            txid = entry.get("txid") if isinstance(entry, dict) else None
            if not txid:
                continue
            try:
                tx, _ = parse_tx(bytes.fromhex(self.api.tx_hex(txid)))
            except (ApiError, ParseError, ValueError):
                continue  # tx могла уже уйти из мемпула (замена/блок) — не страшно
            info = classify(tx, height)
            labels[self.asset_label(info.key, info.label)] += 1
        return labels.most_common(5)

    def asset_label(self, key: str, label: str) -> str:
        """Подпись с именем руны или контракта Alkanes вместо id (поток мемпула, выборка); имена — из кэша
        или сети (руна — etching-транзакция, Alkanes — Espo)."""
        if key.startswith("runes:mint:"):
            block, tx = (int(x) for x in key.split(":")[2:4])
            if name := self.runes.resolve(block, tx):
                return f"Rune mint {name}"
        call = _alkane_call(key)
        if call is not None and self.alkanes is not None and call[:2] not in KNOWN_ALKANES:
            if named := self.alkanes.label(*call):
                return named
        return label

    def _name_alkanes(self, report: BlockReport) -> None:
        if self.alkanes is None:
            return
        calls = [(c, b) for k, b in report.items.items() if (c := _alkane_call(k)) is not None]
        calls.sort(key=lambda cb: cb[1].count, reverse=True)
        for call, bucket in calls[: self.resolve_rune_names]:
            if call[:2] in KNOWN_ALKANES:
                continue  # DIESEL и др. названы классификатором без сети
            if named := self.alkanes.label(*call):
                bucket.label = named

    def _name_runes(self, report: BlockReport) -> None:
        mints = [(k, b) for k, b in report.items.items() if k.startswith("runes:mint:")]
        mints.sort(key=lambda kv: kv[1].count, reverse=True)
        for key, bucket in mints[: self.resolve_rune_names]:
            block, tx = (int(x) for x in key.split(":")[2:4])
            name = self.runes.resolve(block, tx)
            if name:
                bucket.label = f"Rune mint {name}"
