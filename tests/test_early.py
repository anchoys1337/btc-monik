"""Задача 2: правило 7 (новый/растущий актив), метрики кошельков, правило 8 (крупный своп)."""

from __future__ import annotations

from helpers import bucket, detector, history, report

from btcmon.analyzer import SwapTx
from btcmon.config import Config
from btcmon.detector import early_score
from btcmon.state import State

QNTM = "json:qbrc-20:mint:qntm"
UG = "runes:mint:1:0"


def kinds(alerts):
    return [(a.kind, a.key) for a in alerts]


def test_bucket_wallet_metrics():
    b = bucket("x", "ord_json", 60, wallets=40, top=21)
    assert b.wallets == 40
    assert abs(b.top_share - 21 / 60) < 1e-9


def test_new_asset_with_crowd_alerts():
    r = report({QNTM: bucket("qbrc-20 mint «qntm»", "ord_json", 60, wallets=40)})
    alerts = [a for a in detector().on_block(r) if a.kind == "early"]
    assert kinds(alerts) == [("early", f"early:{QNTM}")]
    assert alerts[0].level == "warn"
    assert dict(alerts[0].fields)["Кто"] == "толпа\n40 кошельков"


def test_single_bot_is_not_early():
    # 30 кошельков дают «толпу», но 90% tx платят на один адрес — это бот, баллов не хватает
    r = report({QNTM: bucket("qbrc-20", "ord_json", 60, wallets=30, top=54)})
    assert not [a for a in detector().on_block(r) if a.kind == "early"]


def test_single_bot_is_not_early_with_history():
    # в проде история есть всегда: «не было в прошлом блоке» не даёт балл роста поверх новизны,
    # иначе бот (90% tx на один адрес) набирает порог
    state = State()
    state.history = history(900_000, {})
    r = report({QNTM: bucket("qbrc-20", "ord_json", 60, wallets=30, top=54)})
    assert not [a for a in detector(state).on_block(r) if a.kind == "early"]


def test_growth_point_needs_previous_share():
    cfg = Config()
    new = early_score(cfg, 40, 60, 0.015, 0.0, 0.0, 10, 0.1, None)
    assert new.points == 2 and not any("прошлому блоку" in x or "не было" in x for x in new.reasons)
    grew = early_score(cfg, 40, 60, 0.015, 0.0, 0.005, 10, 0.1, None)
    assert grew.points == 3 and any("к прошлому блоку" in x for x in grew.reasons)


def test_early_skips_asset_with_live_item_wave():
    # блок N: правило 1 (15% tx); блок N+1: 10% — ниже порога пункта 1, но волна item жива:
    # «Растущий актив, рост ×24 к фону» был бы дублем на спаде
    state = State()
    state.history = history(900_000, {})
    d = detector(state)
    r1 = report({QNTM: bucket("qbrc-20", "ord_json", 600, wallets=400)}, height=900_000)
    assert ("item", f"item:{QNTM}") in kinds(d.on_block(r1))
    d.record(r1)  # как монитор: блок N уходит в фон (×24 к фону 0.42%)
    nxt = d.on_block(report({QNTM: bucket("qbrc-20", "ord_json", 400, wallets=300)}, height=900_001))
    assert not [a for a in nxt if a.kind == "early"]


def test_muted_early_takes_no_slot():
    # заглушённые активы не занимают места среди 5 ранних алертов блока
    items = {f"json:old:mint:{n}": bucket(f"old {n}", "ord_json", 200, wallets=150) for n in range(5)}
    items[QNTM] = bucket("qbrc-20", "ord_json", 60, wallets=40)
    alerts = detector(mute=["early:json:old"]).on_block(report(items))
    assert [a.key for a in alerts if a.kind == "early"] == [f"early:{QNTM}"]


def test_fee_premium_counts():
    r = report({QNTM: bucket("qbrc-20", "ord_json", 50, wallets=10, rate=30.0)})
    alerts = [a for a in detector().on_block(r) if a.kind == "early"]
    assert len(alerts) == 1
    assert "переплата" in alerts[0].text()


def test_fee_premium_needs_market_fee():
    # живой 979141: блок забит суб-сатошными минтами (медиана 0.14 sat/vB); бот (2 кошелька, 96% tx на
    # один адрес) платил обычный 1 sat/vB — это не «переплата ×7», порог он набирать не должен
    bot = report({"brc-20:transfer:gatev": bucket("BRC-20 transfer «gatev»", "brc20", 79, wallets=2, top=76,
                                                  rate=1.0)}, median=0.14)
    assert not [a for a in detector().on_block(bot) if a.kind == "early"]
    # настоящая переплата в таком блоке по-прежнему видна: 3 sat/vB к рыночному минимуму 1 sat/vB
    hot = report({QNTM: bucket("qbrc-20", "ord_json", 60, wallets=10, rate=3.0)}, median=0.14)
    alerts = [a for a in detector().on_block(hot) if a.kind == "early"]
    assert alerts and "переплата ×3.0" in alerts[0].text()


def test_rising_asset_is_high_with_many_signals():
    state = State()
    state.history = history(900_000, {UG: 0.01})
    r = report({UG: bucket("Rune mint UNCOMMON•GOODS", "runes", 240, wallets=150)})
    alerts = [a for a in detector(state).on_block(r) if a.kind == "early"]
    assert kinds(alerts) == [("early", f"early:{UG}")]
    assert alerts[0].level == "high"


def test_established_asset_is_not_early():
    state = State()
    state.history = history(900_000, {UG: 0.05})  # фон 5% — постоянный трафик, не «ранний»
    r = report({UG: bucket("Rune mint", "runes", 240, wallets=150)})
    assert not [a for a in detector(state).on_block(r) if a.kind == "early"]


def test_same_block_twice_does_not_repeat():
    d = detector()
    r = report({QNTM: bucket("qbrc-20", "ord_json", 60, wallets=40)})
    assert [a for a in d.on_block(r) if a.kind == "early"]
    assert not [a for a in d.on_block(r) if a.kind == "early"]


def test_escalates_after_tripling():
    d = detector()
    d.on_block(report({QNTM: bucket("qbrc-20", "ord_json", 60, wallets=40)}, height=900_000))
    again = d.on_block(report({QNTM: bucket("qbrc-20", "ord_json", 100, wallets=70)}, height=900_001))
    assert not [a for a in again if a.kind == "early"]
    big = d.on_block(report({QNTM: bucket("qbrc-20", "ord_json", 200, wallets=150)}, height=900_002))
    assert [a for a in big if a.kind == "early"]


def test_rule1_asset_is_not_doubled_by_early():
    r = report({QNTM: bucket("qbrc-20", "ord_json", 600, wallets=400)})  # 15% tx — дело правила 1
    got = kinds(detector().on_block(r))
    assert ("item", f"item:{QNTM}") in got
    assert ("early", f"early:{QNTM}") not in got


def test_rule1_alert_shows_wallets_and_premium():
    r = report({QNTM: bucket("qbrc-20", "ord_json", 600, wallets=400, rate=25.0)})
    item = next(a for a in detector().on_block(r) if a.kind == "item")
    assert "кошельков" in item.text() and "переплата" in item.text()


def test_aggregate_keys_are_not_early():
    # «переводы/консолидации» — сумма разных активов, а не актив: рост после минта — не ранний сигнал
    for key, cat in (("alkanes:transfer", "alkanes"), ("runes:transfer", "runes"), ("runes:cenotaph", "runes")):
        r = report({key: bucket("агрегат", cat, 60, wallets=40)})
        assert not [a for a in detector().on_block(r) if a.kind == "early"], key


def test_swaps_are_not_early():
    r = report({"swap:thor:out": bucket("THORChain/Maya: выплата", "swaps", 60, wallets=60)})
    assert not [a for a in detector().on_block(r) if a.kind == "early"]


def test_big_swaps_capped_at_three_per_block():
    swaps = [SwapTx(f"{i:064x}", "swap:thor:out", "THORChain/Maya: выплата", 12 * 10**8, 5.0) for i in range(5)]
    swaps.append(SwapTx("ff" * 32, "swap:lifi", "Своп LI.FI", 5 * 10**8, 5.0))
    alerts = [a for a in detector().on_block(report({}, swaps=swaps)) if a.kind == "swapbig"]
    assert len(alerts) == 3
    assert all(a.key.startswith("swapbig:") for a in alerts)
