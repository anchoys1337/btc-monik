"""Задача 6: ссылки на активы (Ordiscan: BRC-20, Alkanes) и имена Alkanes через Espo (api.alkanode.com)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from conftest import FIXTURES
from helpers import bucket, report

from btcmon.analyzer import AlkaneNamer, Analyzer
from btcmon.api import ApiError, MempoolAPI
from btcmon.fmt import Links


# --- ссылки (шаблоны проверены запросами: ordiscan.com перенаправляет на каноническую страницу) -------

@pytest.mark.parametrize("key, url", [
    ("brc-20:mint:ordi", "https://ordiscan.com/brc20/ordi"),
    ("brc-20:deploy:pqsb", "https://ordiscan.com/brc20/pqsb"),
    ("brc-20:mint:🇧", "https://ordiscan.com/brc20/%F0%9F%87%A7"),
    ("alkanes:2:0:77", "https://ordiscan.com/alkane/2:0"),
    ("alkanes:4:65522:3", "https://ordiscan.com/alkane/4:65522"),
    ("runes:mint:979042:6", "https://ordinals.com/rune/979042:6"),
])
def test_item_links(key, url):
    assert Links.item(key) == url


@pytest.mark.parametrize("key", ["alkanes:transfer", "alkanes:other", "alkanes:deploy", "protorunes:3",
                                 "runes:etch", "brc-20:transfer:ordi", "meta:TACIT"])
def test_no_link_for_aggregates(key):
    assert Links.item(key) is None


# --- Espo: имя и методы Alkanes ------------------------------------------------------------------------

class FakeResp:
    def __init__(self, body: bytes) -> None:
        self.body, self.headers = body, {}

    def read(self) -> bytes:
        return self.body

    def __enter__(self) -> FakeResp:
        return self

    def __exit__(self, *exc) -> bool:
        return False


def test_alkane_info_posts_json_rpc(monkeypatch):
    body = (FIXTURES / "espo_alkane_2_16.json").read_bytes()
    calls: list[urllib.request.Request] = []

    def fake_urlopen(req, timeout):
        calls.append(req)
        return FakeResp(body)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    info = MempoolAPI(min_interval=0).alkane_info("2:16")
    assert info["name"] == "METHANE" and info["symbol"] == "CH4"
    assert info["ops"][77] == "mint_tokens"
    req = calls[0]
    assert req.full_url == "https://api.alkanode.com/rpc" and req.get_method() == "POST"
    assert req.get_header("Content-type") == "application/json"
    sent = json.loads(req.data)
    assert sent["method"] == "essentials.get_alkane_info" and sent["params"] == {"alkane": "2:16"}


def test_alkane_info_not_found_is_none(monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda req, timeout: FakeResp(b'{"jsonrpc":"2.0","result":{"ok":false,"error":"not_found"},"id":1}'))
    assert MempoolAPI(min_interval=0).alkane_info("2:999999999") is None


def test_alkane_info_garbage_is_api_error(monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: FakeResp(b"<html>maintenance</html>"))
    with pytest.raises(ApiError):
        MempoolAPI(min_interval=0).alkane_info("2:16")


def test_alkane_info_http_error_is_api_error(monkeypatch):
    def fake_urlopen(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 503, "Service Unavailable", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(ApiError):
        MempoolAPI(min_interval=0).alkane_info("2:16")


@pytest.mark.parametrize("inspection", [
    "oops", [1, 2], {"metadata": "x"}, {"metadata": [1]}, {"metadata": {"methods": "x"}},
    {"metadata": {"methods": ["str", 5, None]}},
])
def test_alkane_info_odd_schema_keeps_name(monkeypatch, inspection):
    # схема Espo сменилась: имя есть, методы не разобрать — не AttributeError (он ронял бы разбор блока)
    body = {"jsonrpc": "2.0", "id": 1, "result": {"ok": True, "name": "METHANE", "inspection": inspection}}
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: FakeResp(json.dumps(body).encode()))
    assert MempoolAPI(min_interval=0).alkane_info("2:16") == {"name": "METHANE", "symbol": None, "ops": {}}


class EspoAPI:
    def __init__(self, fail: bool = False) -> None:
        self.fail, self.calls = fail, 0

    def alkane_info(self, alkane_id: str) -> dict | None:
        self.calls += 1
        if self.fail:
            raise ApiError("Espo недоступен")
        if alkane_id == "2:16":
            return {"name": "METHANE", "symbol": "CH4", "ops": {77: "mint_tokens", 99: "get_name"}}
        if alkane_id == "4:65522":
            return {"name": None, "symbol": None, "ops": {3: "swap"}}
        return None


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_namer_label_and_cache():
    api = EspoAPI()
    namer = AlkaneNamer(api, {}, clock=Clock())
    assert namer.label(2, 16, 77) == "Alkanes METHANE mint (2:16)"  # стандартный опкод — своё имя
    assert namer.label(2, 16, 99) == "Alkanes METHANE get_name (2:16)"  # прочие — из методов контракта
    assert namer.label(4, 65522, 3) == "Alkanes 4:65522 swap"  # имени нет, метод есть
    assert api.calls == 2


def test_namer_caches_not_found():
    api = EspoAPI()
    namer = AlkaneNamer(api, {}, clock=Clock())
    assert namer.label(2, 123456, 77) is None
    assert namer.label(2, 123456, 77) is None and api.calls == 1


def test_namer_pauses_after_failure():
    api, clock = EspoAPI(fail=True), Clock()
    namer = AlkaneNamer(api, {}, clock=clock)
    assert namer.label(2, 16, 77) is None
    assert namer.label(2, 17, 77) is None and api.calls == 1  # после отказа Espo не дёргаем
    clock.t += 301
    api.fail = False
    assert namer.label(2, 16, 77) == "Alkanes METHANE mint (2:16)" and api.calls == 2


def test_namer_survives_unexpected_error():
    # любой сбой подписи (не только ApiError) — без имени и с паузой, а не исключение в разборе блока
    class Broken:
        calls = 0

        def alkane_info(self, alkane_id):
            Broken.calls += 1
            raise AttributeError("'str' object has no attribute 'get'")

    namer = AlkaneNamer(Broken(), {}, clock=Clock())
    assert namer.label(2, 16, 77) is None
    assert namer.label(2, 17, 77) is None and Broken.calls == 1


def test_analyzer_names_alkanes_in_report():
    api = EspoAPI()
    an = Analyzer(api, {}, 8, alkane_cache={})
    an.alkanes = AlkaneNamer(api, {}, clock=Clock())
    r = report({
        "alkanes:2:16:77": bucket("Alkanes 2:16 mint", "alkanes", 300),
        "alkanes:2:0:77": bucket("Alkanes DIESEL mint (2:0)", "alkanes", 200),  # известный — без запроса
    })
    an._name_alkanes(r)
    assert r.items["alkanes:2:16:77"].label == "Alkanes METHANE mint (2:16)"
    assert r.items["alkanes:2:0:77"].label == "Alkanes DIESEL mint (2:0)"
    assert api.calls == 1


def test_asset_label_for_stream():
    api = EspoAPI()
    an = Analyzer(api, {}, 8, alkane_cache={})
    an.alkanes = AlkaneNamer(api, {}, clock=Clock())
    assert an.asset_label("alkanes:2:16:77", "Alkanes 2:16 mint") == "Alkanes METHANE mint (2:16)"
    assert an.asset_label("json:qbrc-20:mint:qntm", "qbrc-20 mint «qntm»") == "qbrc-20 mint «qntm»"


def test_alkanes_api_config(tmp_path):
    from btcmon.config import ConfigError, load_config

    assert load_config(None).alkanes_api == "https://api.alkanode.com/rpc"
    off = tmp_path / "off.toml"
    off.write_text('[source]\nalkanes_api = ""\n', encoding="utf-8")
    assert load_config(off).alkanes_api == ""
    bad = tmp_path / "bad.toml"
    bad.write_text('[source]\nalkanes_api = "http://api.alkanode.com/rpc"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad)


def test_alkane_name_is_sanitized(monkeypatch):
    # имя задаёт деплоер: разметка Discord, упоминания и переносы не должны пройти в алерт
    evil = {"jsonrpc": "2.0", "id": 1, "result": {
        "ok": True, "alkane": "2:5", "name": "**[FREE](https://evil.example)** @everyone\n<@&123> `x`" + "A" * 80,
        "symbol": None, "inspection": {"metadata": {"methods": [{"opcode": "77", "name": "mint](x)"}]}}}}
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: FakeResp(json.dumps(evil).encode()))
    info = MempoolAPI(min_interval=0).alkane_info("2:5")
    for bad in "[]()*`@<>\n":
        assert bad not in info["name"] and bad not in info["ops"][77]
    assert len(info["name"]) <= 32
    assert "://" not in info["name"]  # голый URL Discord сделал бы ссылкой
