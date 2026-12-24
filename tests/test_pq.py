"""Порог «Массовые PQ-транзакции»: мелкие пачки PQ — эксперименты, алерт только на действительно массовые."""

from __future__ import annotations

from helpers import detector, report

from btcmon.analyzer import PostQuantumTx

ADDR = "bc1p" + "q" * 58


def spends(n: int, recipient: str | None = None, start: int = 0) -> list[PostQuantumTx]:
    """n трат замка PQSB: все на recipient или, без него, каждая на свой адрес."""
    return [
        PostQuantumTx(txid=f"{start + i:064x}", scheme="pqsb", role="spend", vsize=150.0, rate=2.0,
                      recipient=recipient or f"bc1q{start + i:038d}", amount=10_000)
        for i in range(n)
    ]


def pq_keys(to_one: int = 0, to_many: int = 0) -> list[str]:
    r = report({})
    r.post_quantum = spends(to_one, recipient=ADDR) + spends(to_many, start=1000)
    return [a.key for a in detector().on_block(r) if a.kind == "post_quantum"]


def test_one_address_needs_150_spends():
    # меньше 150 PQ-транзакций в блоке — шум
    assert pq_keys(to_one=149) == []
    assert pq_keys(to_one=150) == [f"pq:pqsb:spend:{ADDR}"]


def test_scheme_net_needs_150_spends():
    # страховка по схеме (разные адреса) — тот же порог, иначе «массовые» приходили бы и от 60
    assert pq_keys(to_many=149) == []
    assert pq_keys(to_many=150) == ["pq:pqsb:spend:*"]
