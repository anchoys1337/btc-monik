"""Задача 4: поток мемпула — конвертер Esplora JSON, окно, разбор сообщений WS, правило «минт в мемпуле»."""

from __future__ import annotations

import json
import re

import pytest

from conftest import FIXTURES, HEIGHT, load_tx
from helpers import bucket, detector, report

from btcmon.classify import classify
from btcmon.notify import _to_console
from btcmon import stream as stream_mod
from btcmon.stream import MempoolStream, MempoolWindow, StreamEntry, esplora_to_tx, make_entry

QNTM = "json:qbrc-20:mint:qntm"
NOW = 1_700_000_000.0


def entry(ts: float, key: str = QNTM, payer: str = "p", rate: float = 5.0, category: str = "ord_json",
          label: str = "qbrc-20 mint «qntm»") -> StreamEntry:
    return StreamEntry(ts, key, label, category, payer, rate)


@pytest.mark.parametrize("name", ["ug_mint", "atom_nft", "brc20_deploy", "thor_out", "tacit", "metaid"])
def test_esplora_json_gives_same_tx_as_raw(name):
    j = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    tx, raw = esplora_to_tx(j), load_tx(name)
    assert tx == raw  # txid, входы с witness, выходы, weight — всё как у разбора сырых байт
    assert classify(tx, HEIGHT).key == classify(raw, HEIGHT).key


def test_live_ws_sample_converts():
    for j in json.loads((FIXTURES / "ws_added.json").read_text(encoding="utf-8")):
        e = make_entry(j, HEIGHT, NOW)
        assert e.key and e.rate is not None and e.payer


def test_window_prunes_old_and_counts_payers():
    w = MempoolWindow(600)
    for ts, payer in ((0, "p1"), (100, "p2"), (100, "p2"), (700, "p3")):
        w.add(entry(NOW + ts, payer=payer))
    s = w.stats(NOW + 700)[QNTM]
    assert (s.count, s.payers) == (3, 2)
    assert s.top_share == pytest.approx(2 / 3)
    assert w.first_seen(QNTM) == NOW  # активность шла без перерывов дольше окна


def test_first_seen_resets_after_pause():
    w = MempoolWindow(600)
    w.add(entry(NOW))
    w.add(entry(NOW + 2000))  # пауза дольше окна — это уже новая волна
    assert w.first_seen(QNTM) == NOW + 2000


def test_stream_handle_skips_garbage():
    s = MempoolStream("wss://example", MempoolWindow(600), lambda: HEIGHT)
    assert s.handle("not json") == 0
    assert s.handle(json.dumps({"mempool-transactions": {"added": [{"txid": "x"}]}})) == 0
    sample = json.loads((FIXTURES / "ws_added.json").read_text(encoding="utf-8"))
    assert s.handle(json.dumps({"mempool-transactions": {"added": sample}})) == len(sample)


def window_with(n_mint: int, payers: int, t0: float = NOW) -> MempoolWindow:
    w = MempoolWindow(600)
    for i in range(100):
        w.add(entry(t0 - 100 + i * 0.5, key="payment", category="payment", label="Обычные платежи",
                    payer=f"x{i}", rate=2.0))
    for i in range(n_mint):
        w.add(entry(t0 - 50 + i * 0.1, payer=f"m{i % payers}"))
    return w


def test_mempool_mint_alerts_once_per_wave():
    d = detector()
    w = window_with(60, 50)
    alerts = d.on_stream(w, NOW, lambda key, label: label.upper())
    assert [(a.kind, a.key) for a in alerts] == [("mempool_mint", f"mp:{QNTM}")]
    assert "QBRC-20" in alerts[0].title  # подпись прошла через namer (имя руны)
    assert not d.on_stream(w, NOW + 30)
    for i in range(130):  # ×3 — эскалация
        w.add(entry(NOW + 31, payer=f"n{i}"))
    assert [a.kind for a in d.on_stream(w, NOW + 31)] == ["mempool_mint"]


def test_mempool_bot_is_quiet():
    assert not detector().on_stream(window_with(60, 1), NOW)


@pytest.mark.parametrize("n_tx, wave", [(60, "early"), (600, "item")])
def test_mempool_mint_skips_asset_with_live_block_wave(n_tx, wave):
    # о минте уже был алерт по блоку (ранний или правило 1) — «минт в мемпуле» его не повторяет
    d = detector()
    alerts = d.on_block(report({QNTM: bucket("qbrc-20", "ord_json", n_tx, wallets=n_tx // 2 + 10)}, height=900_000))
    assert (wave, f"{wave}:{QNTM}") in [(a.kind, a.key) for a in alerts]
    d.state.last_height = 900_000
    assert not d.on_stream(window_with(60, 50), NOW)


def crowded_window() -> MempoolWindow:
    """5 крупных минтов (по 120 tx от 100 плательщиков) и фон платежей."""
    w = window_with(0, 1)
    for n in range(5):
        for i in range(120):
            w.add(entry(NOW - 50 + i * 0.1, key=f"json:old:mint:{n}", label=f"old {n}", payer=f"o{n}-{i % 100}"))
    return w


def test_mempool_cap_counts_alerts_not_candidates():
    # 5 идущих минтов в кулдауне не заслоняют шестой, новый: потолок — на алерты, а не на кандидатов
    d = detector()
    w = crowded_window()
    assert len(d.on_stream(w, NOW)) == 5
    for i in range(60):
        w.add(entry(NOW + 1 + i * 0.1, payer=f"m{i % 50}"))
    assert [a.key for a in d.on_stream(w, NOW + 30)] == [f"mp:{QNTM}"]


def test_muted_mempool_mint_takes_no_slot():
    w = crowded_window()
    for i in range(60):
        w.add(entry(NOW - 40 + i * 0.1, payer=f"m{i % 50}"))
    assert [a.key for a in detector(mute=["mp:json:old"]).on_stream(w, NOW)] == [f"mp:{QNTM}"]


def test_mempool_premium_needs_market_fee():
    # мемпул забит суб-сатошными минтами (0.12 sat/vB): бот на 1 sat/vB — не «переплата ×8»
    w = MempoolWindow(600)
    for i in range(300):
        w.add(entry(NOW - 100 + i * 0.3, key="runes:mint:1:0", category="runes", label="UG", payer=f"u{i}",
                    rate=0.12))
    for i in range(60):
        w.add(entry(NOW - 50 + i * 0.1, payer="bot", rate=1.0))
    assert f"mp:{QNTM}" not in [a.key for a in detector().on_stream(w, NOW)]


def test_early_block_alert_says_since_when_in_mempool():
    d = detector()
    d.stream = window_with(60, 50)
    r = report({QNTM: bucket("qbrc-20 mint «qntm»", "ord_json", 60, wallets=40)})
    early = next(a for a in d.on_block(r) if a.kind == "early")
    assert "в мемпуле с <t:" in early.text()


def test_discord_time_tag_is_readable_in_console():
    assert re.fullmatch(r"с \d\d:\d\d", _to_console("с <t:1700000000:t>"))


def test_stream_survives_latency_spikes(monkeypatch):
    # после тяжёлого блока (979073: 6780 tx) разбор отстаёт от потока, и пинг-таймаут websockets (20 с)
    # рвал связь с 1011 и ERROR-трейсбеком; мёртвую связь и так ловит своё «молчание 180 с»
    seen: dict = {}
    s = MempoolStream("wss://example", MempoolWindow(600), lambda: HEIGHT)

    class FakeWS:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def send(self, msg):
            pass

        def recv(self, timeout):
            s.stop()
            raise TimeoutError

    def fake_connect(url, **kw):
        seen.update(kw)
        return FakeWS()

    monkeypatch.setattr(stream_mod, "_ws_connect", fake_connect)
    s._run()
    assert "ping_timeout" in seen and seen["ping_timeout"] is None
