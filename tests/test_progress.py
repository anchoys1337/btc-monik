"""Задача 5: условия этчинга, прогресс минта рун (ordinals.com) и BRC-20 (своя книга деплоев), ETA, вехи."""

from __future__ import annotations

import urllib.error
import urllib.request

import pytest

from conftest import FIXTURES, load_tx
from helpers import bucket, detector, report

from btcmon.analyzer import RuneResolver
from btcmon.api import ApiError, MempoolAPI
from btcmon.chain import Tx, TxOut
from btcmon.progress import Brc20Book, MintProgress, RuneProgress
from btcmon.protocols import U128_MAX, find_runestone
from btcmon.state import State
from btcmon.stream import MempoolWindow, StreamEntry

BLACK = "runes:mint:979042:6"
H = 979_100
NOW = 1_700_000_000.0


# --- условия этчинга (сверено с ordinals.com/rune/<id>) -----------------------------------------

@pytest.mark.parametrize("name, div, premine, terms, cap, amount, turbo", [
    ("rune_etching_0", 2, 42_000_000_000_000, True, 980_000, 2_100_000_000, True),  # BLACK 979042:6
    ("rune_etching_5", 2, 63_000_000, True, 97_000, 21_000, True),                  # BLINK 979045:1677
    ("rune_etching_1", 0, 1_000_000_000, False, None, None, False),                 # BLADE 979042:1007
    ("rune_etching_4", 2, 2_100_000_000, False, None, None, True),                  # BLANK 979045:1676
    ("rune_etching_2", 6, 1_000_000_000_000_000, False, None, None, False),         # QUANTUM•PROOF•MONEY
])
def test_etching_terms_match_ordinals(name, div, premine, terms, cap, amount, turbo):
    rs = find_runestone(load_tx(name))
    assert (rs.divisibility, rs.premine, rs.terms, rs.cap, rs.amount, rs.turbo) == (div, premine, terms, cap, amount, turbo)
    assert (rs.height_start, rs.height_end, rs.offset_start, rs.offset_end) == (None, None, None, None)


def leb(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def runestone_tx(*ints: int) -> Tx:
    payload = b"".join(leb(i) for i in ints)
    script = bytes([0x6A, 0x5D, len(payload)]) + payload  # OP_RETURN OP_13 <push>
    return Tx("00" * 32, 2, [], [TxOut(0, script), TxOut(546, b"\x51")], 0, 400)


def test_height_and_offset_terms():
    rs = find_runestone(runestone_tx(2, 3, 4, 12345, 8, 1000, 10, 500, 12, 980_000, 14, 990_000, 16, 5, 18, 100))
    assert rs.terms and not rs.turbo
    assert (rs.cap, rs.amount, rs.height_start, rs.height_end, rs.offset_start, rs.offset_end) == (
        1000, 500, 980_000, 990_000, 5, 100)


def test_terms_need_terms_flag():
    rs = find_runestone(runestone_tx(2, 1, 4, 12345, 8, 1000, 10, 500))  # флаг только etching
    assert rs.etching and not rs.terms and rs.cap is None and rs.amount is None


# --- RuneResolver v2: условия в кэше --------------------------------------------------------------

class EtchAPI:
    """Etching-транзакции из фикстур по (блок, индекс); считает запросы."""

    TXS = {(979042, 6): "rune_etching_0", (979045, 1677): "rune_etching_5", (979042, 1007): "rune_etching_1"}

    def __init__(self) -> None:
        self.calls = 0

    def block_hash(self, h: int) -> str:
        self.calls += 1
        return f"hash{h}"

    def block_txid(self, block_hash: str, i: int) -> str:
        self.calls += 1
        return f"{block_hash[4:]}:{i}"

    def tx_hex(self, txid: str) -> str:
        self.calls += 1
        block, i = (int(x) for x in txid.split(":"))
        return (FIXTURES / f"{self.TXS[(block, i)]}.hex").read_text(encoding="ascii").strip()


def test_resolver_info_keeps_terms():
    api = EtchAPI()
    r = RuneResolver(api, {})
    info = r.info(979042, 6)
    assert info["name"] == "BLACK" and info["v"] == 2 and info["terms"]
    assert (info["cap"], info["amount"], info["premine"], info["div"], info["block"]) == (
        980_000, 2_100_000_000, 42_000_000_000_000, 2, 979042)
    calls = api.calls
    assert r.info(979042, 6) == info and api.calls == calls  # второй раз — из кэша


def test_resolver_refetches_v1_entry_only_for_terms():
    api = EtchAPI()
    r = RuneResolver(api, {"979042:6": {"name": "BLACK", "symbol": "ᛒ"}})  # запись старого формата
    assert r.resolve(979042, 6) == "BLACK" and api.calls == 0  # имени хватает старой записи
    assert r.info(979042, 6)["cap"] == 980_000 and api.calls == 3


def test_genesis_rune_info():
    info = RuneResolver(EtchAPI(), {}).info(1, 0)
    assert (info["name"], info["cap"], info["amount"], info["hs"], info["he"]) == (
        "UNCOMMON•GOODS", U128_MAX, 1, 840_000, 1_050_000)


# --- ordinals.com: сколько раз заминчено ------------------------------------------------------------

class FakeResp:
    def __init__(self, body: bytes) -> None:
        self.body, self.headers = body, {}

    def read(self) -> bytes:
        return self.body

    def __enter__(self) -> FakeResp:
        return self

    def __exit__(self, *exc) -> bool:
        return False


def test_rune_status_reads_rune_page(monkeypatch):
    # JSON API на ordinals.com выключен (406), поэтому источник — страница руны
    body = (FIXTURES / "ord_rune_page.html").read_bytes()
    calls: list[urllib.request.Request] = []

    def fake_urlopen(req, timeout):
        calls.append(req)
        return FakeResp(body)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    st = MempoolAPI(min_interval=0).rune_status("873278:1")
    assert st == {"mints": 7_771, "mintable": True}
    assert [c.full_url for c in calls] == ["https://ordinals.com/rune/873278:1"]
    assert calls[0].get_header("Accept") == "text/html"


@pytest.mark.parametrize("body", [b"<html>Just a moment...</html>", b""])
def test_rune_status_rejects_unknown_page(monkeypatch, body):
    # заглушка вместо страницы: алерт уйдёт без прогресса, а не с «заминчено 0%»
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: FakeResp(body))
    with pytest.raises(ApiError):
        MempoolAPI(min_interval=0).rune_status("979042:6")


# --- строка прогресса рун ---------------------------------------------------------------------------

class StatusAPI:
    def __init__(self, mints: int = 0, fail: bool = False) -> None:
        self.mints, self.fail, self.calls = mints, fail, 0

    def rune_status(self, rune_id: str) -> dict:
        self.calls += 1
        if self.fail:
            raise ApiError("ordinals.com недоступен")
        return {"mints": self.mints, "mintable": True}


def rune_progress(mints: int = 441_000, fail: bool = False) -> tuple[RuneProgress, StatusAPI]:
    api = StatusAPI(mints, fail)
    return RuneProgress(RuneResolver(EtchAPI(), {}), api), api


def test_rune_line_percent_and_eta():
    rp, _ = rune_progress(441_000)
    line = rp.line(BLACK, pace=3_200, height=H, mempool_n=0)
    assert "Заминчено 45%" in line and "осталось 539 000 минтов" in line
    assert "~169 бл." in line and "~28 ч" in line  # (980 000 − 441 000) / 3 200 = 168.4 блока


def test_rune_line_mempool_without_pace():
    rp, _ = rune_progress(441_000)
    line = rp.line(BLACK, pace=None, height=H, mempool_n=1_200)
    assert "+1 200 в мемпуле" in line and "темп" not in line


def test_rune_status_cached_per_block():
    rp, api = rune_progress()
    rp.line(BLACK, 100, H, 0)
    rp.line(BLACK, 100, H, 0)
    assert api.calls == 1
    rp.line(BLACK, 100, H + 1, 0)
    assert api.calls == 2


def test_ordinals_down_gives_none_once_per_block():
    rp, api = rune_progress(fail=True)
    assert rp.line(BLACK, 100, H, 0) is None
    assert rp.line("runes:mint:979045:1677", 100, H, 0) is None
    assert api.calls == 1  # отказ — до следующего блока ordinals.com не дёргаем


def test_rune_closed_by_cap():
    rp, _ = rune_progress(980_000)
    assert rp.status(BLACK, H).closed
    assert "Минт закрыт" in rp.line(BLACK, 100, H, 0)


def test_genesis_rune_shows_window_not_percent():
    rp, _ = rune_progress(181_170_402)
    line = rp.line("runes:mint:1:0", pace=50, height=H, mempool_n=0)
    assert "%" not in line and "до блока 1 050 000" in line


def test_rune_without_terms_has_no_progress():
    rp, api = rune_progress()
    assert rp.line("runes:mint:979042:1007", 100, H, 0) is None  # BLADE: только премайн
    assert api.calls == 0


def test_not_a_rune_key():
    rp, api = rune_progress()
    assert rp.line("brc-20:mint:ordi", 10, H, 0) is None and api.calls == 0


# --- BRC-20: прогресс по своей книге деплоев --------------------------------------------------------

def brc(op: str, tick: str, amt: float | None = None, max_: float | None = None, lim: float | None = None) -> dict:
    return {"op": op, "tick": tick, "amt": amt, "max": max_, "lim": lim}


def brc_report(height: int, *ops: dict):
    r = report({}, height=height)
    r.brc20 = list(ops)
    return r


def test_brc20_progress_from_seen_deploy():
    book = Brc20Book(State())
    book.on_block(brc_report(H, brc("deploy", "moon", max_=21_000.0, lim=1_000.0), brc("mint", "moon", 1_000.0)))
    book.on_block(brc_report(H + 1, *[brc("mint", "moon", 1_000.0)] * 8,
                             brc("mint", "moon", 5_000.0)))  # больше lim — недействителен
    p = book.status("moon")
    assert (p.done, p.total, p.since) == (9_000.0, 21_000.0, H)
    line = book.line("moon", pace=8)
    assert "Заминчено 43%" in line and "осталось 12 минтов" in line
    assert "~2 бл." in line  # осталось 12 000, темп 8 минтов × lim 1 000


def test_brc20_mint_without_seen_deploy_has_no_progress():
    book = Brc20Book(State())
    book.on_block(brc_report(H, brc("mint", "ordi", 1_000.0)))
    assert book.line("ordi", pace=1) is None


def test_brc20_first_deploy_wins_and_cap_closes():
    book = Brc20Book(State())
    book.on_block(brc_report(H, brc("deploy", "tiny", max_=2_000.0, lim=1_000.0),
                             brc("deploy", "tiny", max_=9_999_999.0, lim=1.0)))  # повторный деплой недействителен
    book.on_block(brc_report(H + 1, *[brc("mint", "tiny", 1_000.0)] * 3))
    p = book.status("tiny")
    assert (p.done, p.total, p.closed) == (2_000.0, 2_000.0, True)
    assert "Минт закрыт" in book.line("tiny", pace=3)


def test_brc20_same_block_twice_counts_once():
    book = Brc20Book(State())
    book.on_block(brc_report(H, brc("deploy", "moon", max_=21_000.0, lim=1_000.0)))
    r = brc_report(H + 1, brc("mint", "moon", 1_000.0))
    book.on_block(r)
    book.on_block(r)  # реорг на вершине: тот же блок ещё раз
    assert book.status("moon").done == 1_000.0


def test_brc20_book_lives_in_state():
    st = State()
    Brc20Book(st).on_block(brc_report(H, brc("deploy", "moon", max_=21_000.0, lim=1_000.0)))
    assert Brc20Book(st).status("moon").total == 21_000.0


# --- детектор: строка прогресса в алертах и вехи ----------------------------------------------------

def rune_block(h: int, count: int = 60) -> object:
    return report({BLACK: bucket("Rune mint BLACK", "runes", count, wallets=40)}, height=h)


def test_early_alert_carries_progress_line():
    d = detector()
    rp, _ = rune_progress(441_000)
    d.progress = MintProgress(rp, None)
    early = next(a for a in d.on_block(rune_block(H)) if a.kind == "early")
    assert "Заминчено 45%" in early.text()


def test_alert_goes_out_without_progress_when_ordinals_down():
    d = detector()
    rp, _ = rune_progress(fail=True)
    d.progress = MintProgress(rp, None)
    early = next(a for a in d.on_block(rune_block(H)) if a.kind == "early")
    assert "Заминчено" not in early.text()


def test_milestones_fire_once_each():
    d = detector()
    rp, api = rune_progress()
    d.progress = MintProgress(rp, None)

    def block(h: int, mints: int) -> list[str]:
        api.mints = mints
        return [a.key for a in d.on_block(rune_block(h)) if a.kind == "progress"]

    assert block(H, 100_000) == []  # ранний алерт этого блока сам несёт строку прогресса
    assert block(H + 1, 500_000) == [f"progress:{BLACK}:50"]
    assert block(H + 2, 600_000) == []
    assert block(H + 3, 890_000) == [f"progress:{BLACK}:90"]
    assert block(H + 4, 980_000) == [f"progress:{BLACK}:100"]
    assert block(H + 5, 980_000) == []


def test_milestone_jump_fires_only_highest():
    d = detector()
    rp, api = rune_progress()
    d.progress = MintProgress(rp, None)
    api.mints = 100_000
    d.on_block(rune_block(H))
    api.mints = 950_000
    assert [a.key for a in d.on_block(rune_block(H + 1)) if a.kind == "progress"] == [f"progress:{BLACK}:90"]


def test_milestones_marked_silently_by_block_alert():
    d = detector()
    rp, api = rune_progress(600_000)
    d.progress = MintProgress(rp, None)
    assert [a.kind for a in d.on_block(rune_block(H))] == ["early"]  # 61% уже в строке раннего алерта
    assert not [a for a in d.on_block(rune_block(H + 1)) if a.kind == "progress"]


def test_no_progress_requests_without_wave():
    d = detector()
    rp, api = rune_progress(500_000)
    d.progress = MintProgress(rp, None)
    d.on_block(rune_block(H, count=30))  # меньше порога раннего сигнала — волны нет
    assert api.calls == 0


def test_mempool_mint_alert_carries_progress():
    d = detector()
    rp, _ = rune_progress(441_000)
    d.progress = MintProgress(rp, None)
    d.state.last_height = H
    w = MempoolWindow(600)
    for i in range(100):
        w.add(StreamEntry(NOW - 100 + i * 0.5, "payment", "Обычные платежи", "payment", f"x{i}", 2.0))
    for i in range(60):
        w.add(StreamEntry(NOW - 50 + i * 0.1, BLACK, "Rune mint 979042:6", "runes", f"m{i}", 5.0))
    text = d.on_stream(w, NOW)[0].text()
    assert "+60 в мемпуле" in text and "Заминчено 45%" in text


class BrokenProgress:
    def status(self, key, height):
        raise RuntimeError("баг в прогрессе")

    def line(self, key, pace, height, mempool_n=0):
        raise RuntimeError("баг в прогрессе")


def test_progress_bug_does_not_kill_alert():
    d = detector()
    d.progress = BrokenProgress()
    kinds = [a.kind for a in d.on_block(rune_block(H))]
    assert kinds == ["early"]


def test_ord_api_base_config(tmp_path):
    from btcmon.config import ConfigError, load_config

    assert load_config(None).ord_api_base == "https://ordinals.com"
    off = tmp_path / "off.toml"
    off.write_text('[source]\nord_api_base = ""\n', encoding="utf-8")
    assert load_config(off).ord_api_base == ""  # пусто — прогресс рун выключен
    bad = tmp_path / "bad.toml"
    bad.write_text('[source]\nord_api_base = "http://ordinals.com"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad)
