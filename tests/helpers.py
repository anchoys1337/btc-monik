"""Синтетические отчёты блока для тестов правил детектора."""

from __future__ import annotations

from collections import Counter

from btcmon.analyzer import BlockReport, Bucket, SwapTx
from btcmon.classify import CATEGORY_LABELS
from btcmon.config import Config
from btcmon.detector import Detector
from btcmon.fmt import Links
from btcmon.state import State

TOP_SCRIPT = b"\x00\x14" + b"\xee" * 20


def bucket(label: str, category: str, count: int, wallets: int = 0, top: int = 0, rate: float = 10.0) -> Bucket:
    """count tx; wallets различных получателей, из них главный — в top tx (остальные по одному разу)."""
    b = Bucket(label, category)
    b.count, b.vsize, b.rates = count, count * 150.0, [rate] * count
    b.fees, b.example = int(rate * 150 * count), "aa" * 32
    rec: Counter = Counter()
    if top:
        rec[TOP_SCRIPT] = top
    for i in range(wallets - (1 if top else 0)):
        rec[b"\x00\x14" + i.to_bytes(20, "big")] = 1
    b.recipients = rec
    return b


def report(items: dict[str, Bucket], height: int = 900_000, total: int = 4000, median: float = 10.0,
           swaps: list[SwapTx] | None = None) -> BlockReport:
    rest = total - sum(b.count for b in items.values())
    all_items = {**items, "payment": bucket("Обычные платежи", "payment", rest)}
    cats: dict[str, Bucket] = {}
    for b in all_items.values():
        c = cats.setdefault(b.category, Bucket(CATEGORY_LABELS.get(b.category, b.category), b.category))
        c.count += b.count
        c.vsize += b.vsize
        c.fees += b.fees
        c.rates += b.rates
    return BlockReport(
        height=height, hash="00" * 32, timestamp=1_700_000_000, pool="Test", tx_count=total,
        vsize=total * 150.0, fees=sum(b.fees for b in cats.values()), has_fees=True, median_rate=median,
        inscriptions=0, categories=cats, items=all_items, patterns={}, recipients=[], post_quantum=[],
        swaps=list(swaps or []),
    )


def history(height: int, item: dict[str, float], n: int = 36, fee: float = 10.0) -> list[dict]:
    """n блоков фона перед height с одинаковыми долями активов."""
    return [{"h": h, "t": 0, "fee": fee, "cat": {}, "catn": {}, "item": dict(item), "fp": {}}
            for h in range(height - n, height)]


def detector(state: State | None = None, **cfg) -> Detector:
    c = Config()
    for k, v in cfg.items():
        setattr(c, k, v)
    return Detector(c, state or State(), Links("https://mempool.space"))
