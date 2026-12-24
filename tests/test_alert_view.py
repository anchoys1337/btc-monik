"""Вид алертов в Discord: понятные заголовки, колонки вместо сплошного текста, ничего служебного."""

from __future__ import annotations

import pytest
from helpers import bucket, detector, history, report

from btcmon.config import Config
from btcmon.detector import Alert, MempoolSnapshot
from btcmon.fmt import Links, human
from btcmon.notify import Notifier
from btcmon.state import State

BITTY = "runes:mint:944735:1548"


def with_history(**kw) -> State:
    st = State()
    st.history = history(900_000, {}, **kw)
    return st


@pytest.mark.parametrize("label, expected", [
    ("Rune mint BITTY", "Минт руны BITTY"),
    ("BRC-20 transfer «avrqq»", "Переводы BRC-20 «avrqq»"),  # перевод — не минт, раньше заголовок врал
    ("Alkanes METHANE mint (2:16)", "Минт Alkanes METHANE"),
    ("Inscriptions image/webp", "Ординалы webp"),
    ("Inscriptions text/html;charset=utf-8", "Ординалы html"),
    ("OP_RETURN «DICK»", "OP_RETURN «DICK»"),
])
def test_human_names(label, expected):
    assert human(label) == expected


def test_mint_embed_has_columns_and_nothing_technical():
    r = report({BITTY: bucket("Rune mint BITTY", "runes", 977, wallets=2, top=970)}, total=2_700)
    a = next(a for a in detector(with_history()).on_block(r) if a.kind == "item")
    e = Notifier.alert_embed(a)
    assert e["title"] == "🔥 Минт руны BITTY — 977 tx"
    assert e["url"] == "https://ordinals.com/rune/944735:1548"
    assert [(f["name"], f["value"]) for f in e["fields"]] == [
        ("Доля блока", "36%\nновая активность"),
        ("Кто", "похоже на бота\n2 кошелька"),
        ("Комиссия", "10.0 sat/vB"),
    ]
    assert "footer" not in e and a.key not in str(e)


def test_fee_spike_shows_three_previous_blocks():
    st = with_history(fee=1.0)
    for e, ago, avg in zip(st.history[-3:], (30, 20, 5), (1.1, 1.2, 1.3)):
        e["t"], e["avg"] = 1_000_000 - ago * 60, avg
    d = detector(st)
    snap = MempoolSnapshot(1_000_000, 10, 1e6, 20.0, [], 25.0)
    alerts = [a for _ in range(3) for a in d.on_mempool(snap, lambda: [("Rune mint BITTY", 600)])]
    a = next(a for a in alerts if a.kind == "fee_spike")
    assert a.title == "⛽ Скачок комиссий — 20.0 sat/vB"
    assert len(a.fields) == 3
    assert a.fields[0] == ("Блок 899 999", "<t:999700:t>, 5 мин назад\nсредняя 1.30 sat/vB")
    assert "Минт руны BITTY ×600" in a.text() and "25.0 sat/vB" in a.text()


def test_same_link_twice_in_one_message(caplog):
    # Discord схлопывает embeds с одинаковым url в один — второй алерт пропал бы
    caplog.set_level("INFO")
    sent: list[dict] = []
    n = Notifier(Config(webhook_url="https://example.invalid/hook"), Links("https://mempool.space"))
    n._post = lambda url, payload: sent.append(payload) or True
    url = "https://ordinals.com/rune/1:0"
    assert n.send_alerts([Alert("item", "item:x", "warn", "A", ["1"], url=url),
                          Alert("progress", "progress:x", "warn", "B", ["2"], url=url)])
    assert ["url" in e for e in sent[0]["embeds"]] == [True, False]
    assert "алерт item:x | A" in caplog.text  # ключ для mute ищем в журнале


def test_overlong_link_is_dropped():
    # тикер из чужого JSON бывает любой длины; с url длиннее 2048 Discord отклонил бы всё сообщение
    a = Alert("item", "item:x", "warn", "A", ["1"], url="https://ordiscan.com/brc20/" + "x" * 3_000)
    assert "url" not in Notifier.alert_embed(a)
