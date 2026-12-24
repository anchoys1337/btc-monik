"""Задача 3: подробный лог блоков, каналы Discord, сторож, дайджест."""

from __future__ import annotations

from helpers import bucket, report

from btcmon.config import Config
from btcmon.detector import HIGH, WARN, Alert
from btcmon.fmt import Links
from btcmon.notify import Notifier
from btcmon.state import State
from btcmon.watchdog import Digest, Watchdog

QNTM = "json:qbrc-20:mint:qntm"
UG = "runes:mint:1:0"
MIN = 60.0
HOUR = 3600.0


def alert(kind: str, level: str = WARN) -> Alert:
    return Alert(kind, f"{kind}:x", level, f"title {kind}", ["line"], 1.0, 900_000)


# --- лог ----------------------------------------------------------------------------------------

def test_block_log_has_item_metrics_and_old_fields():
    r = report({QNTM: bucket("qbrc-20 mint «qntm»", "ord_json", 60, wallets=40, rate=30.0),
                "brc-20:mint:tiny": bucket("BRC-20 mint «tiny»", "brc20", 5, wallets=5)})
    log = r.to_log(10)
    assert {"top_items", "categories", "top_patterns", "post_quantum"} <= log.keys()
    rows = {row["key"]: row for row in log["items"]}
    assert set(rows) == {QNTM}  # мелочь ниже порога и «обычные платежи» не пишем
    assert rows[QNTM]["wallets"] == 40 and rows[QNTM]["tx"] == 60
    assert rows[QNTM]["fee_x"] == 3.0


# --- каналы -------------------------------------------------------------------------------------

class Capture(Notifier):
    def __init__(self, cfg: Config) -> None:
        super().__init__(cfg, Links("https://mempool.space"))
        self.sent: list[tuple[str, list[dict], str]] = []

    def _deliver(self, url, embeds, content):
        self.sent.append((url, embeds, content))
        return True


def cfg_with(**kw) -> Config:
    c = Config(webhook_url="https://main", mention="@here")
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def test_route_by_alert_kind_with_fallback():
    n = Capture(cfg_with(webhook_degen="https://degen", webhook_blocks="https://blocks"))
    groups = n.route([alert("early"), alert("item"), alert("fee_spike"), alert("swapbig")])
    assert {url: [a.kind for a in g] for url, g in groups.items()} == {
        "https://degen": ["early"], "https://blocks": ["item", "swapbig"], "https://main": ["fee_spike"],
    }


def test_mention_only_in_message_with_high():
    n = Capture(cfg_with(webhook_degen="https://degen"))
    n.send_alerts([alert("early", WARN), alert("fee_spike", HIGH)])
    by_url = {url: content for url, _, content in n.sent}
    assert by_url == {"https://degen": "", "https://main": "@here"}


# --- сторож -------------------------------------------------------------------------------------

def test_watchdog_no_block_alerts_once_then_recovers():
    w = Watchdog(Config(), now=0.0)
    assert w.check(89 * MIN) == []
    first = w.check(91 * MIN)
    assert len(first) == 1 and first[0].level == WARN
    assert w.check(95 * MIN) == []
    w.block_seen(96 * MIN, 900_001)
    back = w.check(96 * MIN)
    assert len(back) == 1 and "900 001" in back[0].lines[0]


def test_watchdog_api_failures():
    w = Watchdog(Config(), now=0.0)
    w.api_fail(10 * MIN)
    assert w.check(24 * MIN) == []
    assert len(w.check(26 * MIN)) == 1
    w.api_ok(27 * MIN)
    w.block_seen(27 * MIN, 900_002)
    assert len(w.check(27 * MIN)) == 1  # восстановление
    assert w.check(28 * MIN) == []


# --- дайджест -----------------------------------------------------------------------------------

def test_digest_period_summary():
    state = State()
    d = Digest(Config(), state)
    d.start(0.0, {UG})
    d.on_block(report({QNTM: bucket("qbrc-20 mint «qntm»", "ord_json", 60), UG: bucket("Rune mint UG", "runes", 300)},
                      height=900_000, median=2.0))
    d.on_block(report({UG: bucket("Rune mint UG", "runes", 200)}, height=900_001, median=5.0))
    d.on_alerts([alert("early"), alert("item"), alert("early")])
    assert not d.due(5 * HOUR)
    assert d.due(6 * HOUR + 1)
    note = d.flush(6 * HOUR + 1, set())
    text = "\n".join([note.title, *note.lines])
    assert "2 блок" in text
    assert "900 000" in text and "900 001" in text
    assert "UG" in text  # топ активов
    new_line = next(line for line in note.lines if line.startswith("Новые активы"))
    assert "qntm" in new_line and "UG" not in new_line  # UG был в фоне на старте периода
    assert state.digest["blocks"] == 0  # новый период начат


def test_digest_lists_new_protocol_tag_once():
    state = State()
    d = Digest(Config(), state)
    d.start(0.0, set())
    d.on_block(report({"meta:TACIT": bucket("Tacit", "meta", 3)}))
    assert "meta:TACIT" in "\n".join(d.flush(7 * HOUR, set()).lines)
    d.on_block(report({"meta:TACIT": bucket("Tacit", "meta", 3)}, height=900_001))
    assert "meta:TACIT" not in "\n".join(d.flush(14 * HOUR, set()).lines)


def test_digest_disabled():
    d = Digest(Config(digest_hours=0), State())
    d.start(0.0, set())
    assert not d.due(100 * HOUR)
