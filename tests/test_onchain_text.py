"""Ревью v2: on-chain строки (тикеры, протоколы, content type, символы рун, имена Alkanes) задаёт кто угодно.

Одиночный суррогат UTF-16 ("\\ud800" в JSON) не должен ронять сохранение state, ссылки и отправку;
разметка Discord из этих строк не должна давать кликабельных ссылок в алертах.
"""

from __future__ import annotations

import json
import urllib.request

import pytest

from conftest import HEIGHT
from helpers import bucket, detector, report

from btcmon.api import clean_name
from btcmon.chain import Tx, TxIn, TxOut
from btcmon.classify import classify
from btcmon.config import Config
from btcmon.fmt import Links
from btcmon.notify import Notifier
from btcmon.progress import Brc20Book
from btcmon.protocols import Inscription, brc20_fields, inscription_key, rune_symbol
from btcmon.state import State, append_jsonl

P2WPKH = b"\x00\x14" + bytes(20)


def opret_tx(payload: bytes) -> Tx:
    assert len(payload) <= 0xFF
    script = b"\x6a" + (bytes([len(payload)]) if len(payload) < 0x4C else b"\x4c" + bytes([len(payload)])) + payload
    vin = [TxIn(bytes(range(32)), 0, b"", 0xFFFFFFFD, [bytes(71), b"\x02" + bytes(32)])]
    return Tx("ab" * 32, 2, vin, [TxOut(50_000, P2WPKH), TxOut(0, script)], 0, 800)


def json_ins(text: str) -> Inscription:
    body = text.encode()
    return Inscription(content_type="text/plain;charset=utf-8", body=body, body_len=len(body))


def utf8_ok(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def no_link(label: str) -> bool:
    return "[" not in label and "://" not in label and "\n" not in label and utf8_ok(label)


# --- одиночные суррогаты ----------------------------------------------------------------------------

SURR_DEPLOY = r'{"p":"brc-20","op":"deploy","tick":"\ud800x","max":"1000","lim":"10"}'


def test_json_fields_drop_lone_surrogates():
    got = brc20_fields(json.loads(SURR_DEPLOY))
    assert got is not None and utf8_ok(got["tick"])


def test_state_saves_after_surrogate_deploy(tmp_path):
    # один дешёвый deploy с "\ud800" в тикере не должен выключать сохранение state на недели
    state = State(path=tmp_path / "state.json")
    r = report({})
    r.brc20 = [brc20_fields(json.loads(SURR_DEPLOY))]
    Brc20Book(state).on_block(r)
    state.save()
    assert State.load(tmp_path / "state.json").brc20_deploys == state.brc20_deploys


def test_rune_symbol_surrogate_is_currency_sign():
    # как char::from_u32 в ord: суррогат — не символ, руна показывается с ¤
    assert rune_symbol(0xD800) == "¤" and rune_symbol(0xDFFF) == "¤"
    assert rune_symbol(ord("Ж")) == "Ж"


def test_alkane_name_drops_lone_surrogates():
    assert clean_name("\ud800METHANE") == "METHANE"


def _opret_info():
    return classify(opret_tx(b'{"p":"\\ud800","op":"mint","tick":"\\ud83d"}'), HEIGHT)


def _brc20_info():
    _, key, label = inscription_key(json_ins(r'{"p":"brc-20","op":"mint","tick":"\ud800x","amt":"1"}'))
    return key, label, "brc20"


@pytest.mark.parametrize("source", ["opret", "brc20"])
def test_surrogate_alerts_are_deliverable(source):
    # 60 tx минта с суррогатом в тикере: алерты блока формируются (ссылка Ordiscan) и кодируются для Discord
    if source == "opret":
        info = _opret_info()
        key, label, category = info.key, info.label, info.category
    else:
        key, label, category = _brc20_info()
    assert utf8_ok(key) and utf8_ok(label)
    alerts = detector().on_block(report({key: bucket(label, category, 60, wallets=40)}))
    assert alerts
    for a in alerts:
        json.dumps(Notifier.alert_embed(a), ensure_ascii=False).encode("utf-8")


# --- страховка на выходе: что бы ни просочилось, сохранение и отправка не падают ---------------------

def test_state_save_survives_bad_string(tmp_path):
    state = State(path=tmp_path / "state.json")
    state.rune_names["1:0"] = {"name": "X", "symbol": "\ud800"}
    state.save()
    assert State.load(tmp_path / "state.json").rune_names["1:0"]["name"] == "X"


def test_append_jsonl_survives_bad_string(tmp_path):
    path = tmp_path / "blocks.jsonl"
    append_jsonl(path, {"label": "\ud800x"})
    assert json.loads(path.read_text(encoding="utf-8"))["label"].endswith("x")


class _Resp:
    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *exc) -> bool:
        return False


def test_discord_post_survives_bad_string(monkeypatch):
    sent: list[bytes] = []

    def fake_urlopen(req, timeout):
        sent.append(req.data)
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    notifier = Notifier(Config(), Links("https://mempool.space"))
    assert notifier._post("https://discord.example/api/webhooks/1/x", {"content": "\ud800ok"})
    assert sent and b"ok" in sent[0]


def test_item_link_survives_bad_string():
    assert Links.item("brc-20:mint:\ud800x").startswith("https://ordiscan.com/brc20/")


# --- разметка Discord из on-chain строк ------------------------------------------------------------

def test_markdown_in_opreturn_protocol_is_not_a_link():
    info = classify(opret_tx(b'{"p":"[mint](https://e.co)","op":"mint"}'), HEIGHT)
    assert info.category == "ord_json" and no_link(info.label)


@pytest.mark.parametrize("ins", [
    json_ins('{"p":"brc-20","op":"mint","tick":"[x](https://e.co)","amt":"1"}'),
    json_ins('{"p":"[a](https://e.co)","op":"[b](https://e.co)","tick":"c"}'),
    Inscription(content_type="image/png", body=b"\x89PNG", body_len=4, metaprotocol="[FREE](https://e.co/x)"),
    Inscription(content_type="text/[x](https://e.co)", body=b"x", body_len=1),
    Inscription(content_type="image/png\n**FAKE**", body=b"x", body_len=1),
])
def test_markdown_in_inscription_label_is_not_a_link(ins):
    _, key, label = inscription_key(ins)
    assert no_link(label) and "**" not in label
    assert "\n" not in key


def test_brc20_link_stays_on_ordiscan():
    # страж решения: ключ хранит тикер как есть (скобки бывают и в настоящих memo: «USDT(TRON)»),
    # а в ссылке он экранирован — разметку [подпись](ссылка) не сломать
    _, key, _ = inscription_key(json_ins('{"p":"brc-20","op":"mint","tick":"[x](y)","amt":"1"}'))
    assert key == "brc-20:mint:[x](y)"
    assert Links.item(key) == "https://ordiscan.com/brc20/%5Bx%5D%28y%29"
