"""Тесты v2: корень v2 в sys.path, загрузка реальных tx mainnet из fixtures/ (hex)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXTURES = Path(__file__).parent / "fixtures"
HEIGHT = 979_040  # высота «сейчас»: все фикстуры из блоков 979xxx, руны давно активны


def load_tx(name: str):
    from btcmon.chain import parse_tx

    raw = bytes.fromhex((FIXTURES / f"{name}.hex").read_text(encoding="ascii").strip())
    tx, end = parse_tx(raw)
    assert end == len(raw), f"{name}: хвост после tx"
    return tx
