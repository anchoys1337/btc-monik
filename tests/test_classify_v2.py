"""Задача 1: слепые зоны классификатора — реальные tx mainnet (fixtures/) и синтетика для того,
чего за 24 блока на mainnet не нашлось (OP_NET, PIPE, JSON в OP_RETURN, разные memo THORChain)."""

from __future__ import annotations

import pytest

from conftest import HEIGHT, load_tx

from btcmon.chain import Tx, TxIn, TxOut
from btcmon.classify import CATEGORY_LABELS, classify


def info(name: str):
    return classify(load_tx(name), HEIGHT)


# --- реальные транзакции --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name, category, key",
    [
        ("shord_env", "meta", "meta:SHORD"),
        ("shord_opret", "meta", "meta:SHORD"),  # одна «магия» в envelope и в OP_RETURN — один ключ
        ("tacit", "meta", "meta:TACIT"),
        ("tacit_env", "meta", "meta:TACIT"),
        ("atom_nft", "meta", "meta:atom:nft"),
        ("charms_spell", "meta", "meta:spell"),
        ("metaid", "meta", "meta:metaid:hide"),
        ("alkanes_deploy", "alkanes", "alkanes:deploy"),
        ("diesel_mint", "alkanes", "alkanes:2:0:77"),
        ("rune_etching_0", "runes", "runes:etch"),  # бинарный коммитмент руны в envelope — не meta
        ("rune_etching_1", "runes", "runes:etch"),
        ("ug_mint", "runes", "runes:mint:1:0"),
        ("xcp_destroy", "stamps", "xcp:destroy"),
        ("xcp_dispenser", "stamps", "xcp:dispenser"),
        ("xcp_issuance", "stamps", "xcp:issuance"),
        ("thor_out", "swaps", "swap:thor:out"),
        ("maya_trade", "swaps", "swap:thor:trade"),
        ("lifi", "swaps", "swap:lifi"),
        ("to_usdt", "swaps", "swap:to:USDT(TRON)"),
        ("qbrc20_mint", "ord_json", "json:qbrc-20:mint:qntm"),
        ("tap_dmt", "ord_json", "json:tap:dmt-mint:gibnat"),
        ("brc20_transfer", "brc20", "brc-20:transfer:avrqq"),
    ],
)
def test_real_tx_key(name, category, key):
    got = info(name)
    assert (got.category, got.key) == (category, key)


def test_binary_envelope_tag_is_not_meta():
    # protobuf-подобный тег envelope: не протокол с именем, классификация по OP_RETURN как раньше
    assert info("binary_envelope").category == "op_return"


def test_meta_labels_name_the_protocol():
    assert "Atomicals" in info("atom_nft").label
    assert "Tacit" in info("tacit").label
    assert "Charms" in info("charms_spell").label
    assert "Alkanes" in info("alkanes_deploy").label


def test_new_categories_have_labels():
    for cat in ("meta", "opnet", "swaps"):
        assert cat in CATEGORY_LABELS


def test_swap_value_is_first_output():
    got = info("thor_out")
    assert got.swap_value == 20563
    assert info("ug_mint").swap_value == 0


def test_brc20_deploy_fields():
    got = info("brc20_deploy").brc20
    assert got is not None and got["op"] == "deploy"
    assert got["max"] and got["max"] > 0


def test_brc20_transfer_has_no_fields():
    assert info("brc20_transfer").brc20 is None


# --- синтетика --------------------------------------------------------------------------------------

P2WPKH = b"\x00\x14" + bytes(20)
CONTROL = b"\xc0" + bytes(32)


def push(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x00"
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data


def op_return(*pushes: bytes) -> bytes:
    return b"\x6a" + b"".join(push(p) for p in pushes)


def make_tx(vout: list[TxOut], tapscript: bytes | None = None) -> Tx:
    witness = [bytes(64), tapscript, CONTROL] if tapscript else [bytes(71), b"\x02" + bytes(32)]
    vin = [TxIn(bytes(range(32)), 0, b"", 0xFFFFFFFD, witness)]
    return Tx("ab" * 32, 2, vin, vout, 0, 800)


def classify_opret(*pushes: bytes):
    return classify(make_tx([TxOut(50_000, P2WPKH), TxOut(0, op_return(*pushes))]), HEIGHT)


OPNET_TAIL = b"\x74\x51\x9c\x63" + push(b"op") + push(b"calldata") + b"\x68"


def test_opnet_with_contract_hash():
    contract = bytes.fromhex("11" * 20)
    script = (push(bytes(32)) + b"\xad" + b"\xa9" + push(bytes(20)) + b"\x88"
              + b"\xa9" + push(contract) + b"\x88" + OPNET_TAIL)
    got = classify(make_tx([TxOut(330, P2WPKH)], script), HEIGHT)
    assert (got.category, got.key) == ("opnet", "opnet:" + "11" * 20)


def test_opnet_without_contract_hash():
    got = classify(make_tx([TxOut(330, P2WPKH)], push(bytes(32)) + b"\xac" + OPNET_TAIL), HEIGHT)
    assert (got.category, got.key) == ("opnet", "opnet:other")


def test_pipe_mint():
    got = classify_opret(b"P", b"M", b"\x01\x02", b"\x00")
    assert (got.category, got.key) == ("meta", "meta:PIPE:mint")


def test_json_in_opreturn():
    got = classify_opret(b'{"p":"x","op":"mint","tick":"AB"}')
    assert (got.category, got.key) == ("ord_json", "opjson:x:mint:ab")


def test_broken_json_in_opreturn_stays_opreturn():
    assert classify_opret(b'{"p":"x",').category == "op_return"


@pytest.mark.parametrize(
    "memo, key",
    [
        (b"=:ETH.USDT-0XDAC17F958D2EE523A2206206994597C13D831EC7:0x1234567890:0/1/0", "swap:thor:swap:ETH.USDT"),
        (b"=:e:0x388C818CA8B9251b393131C08a736A67ccB19297", "swap:thor:swap:ETH.ETH"),
        (b"SWAP:BTC.BTC:bc1qxyz", "swap:thor:swap:BTC.BTC"),
        (b"s:tr:TAen4ksM1X2973Xp5ZBh1pg3am2ug6GWHJ", "swap:thor:swap:TRON.TRX"),
        (b"REFUND:" + b"AB" * 32, "swap:thor:refund"),
        (b"+:BTC.BTC:thor1el4ufmhll3yw7zxzszvfakrk66j7fx0tvcslym", "swap:thor:add"),
    ],
)
def test_thorchain_memos(memo, key):
    got = classify_opret(memo)
    assert (got.category, got.key) == ("swaps", key)
    assert got.swap_value == 50_000


@pytest.mark.parametrize("text", [b"hello:world", b"x:y", b"=:", b"OUT:xyz", b"=:notanasset:addr"])
def test_text_with_colon_is_not_a_swap(text):
    assert classify_opret(text).category == "op_return"


def test_deeply_nested_json_does_not_crash():
    # json.loads на вложенности ~100 000 бросает RecursionError, а не ValueError — блок не должен падать
    deep = b'{"p":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    parts = [deep[i:i + 60_000] for i in range(0, len(deep), 60_000)]
    assert classify_opret(*parts).category == "op_return"


@pytest.mark.parametrize(
    "payload, name",
    [
        (b"CORE\x01" + bytes(20), "Core DAO"),
        (b"SAT+\x01" + bytes(20), "Core DAO"),
        (b"RSKT\x01" + bytes(20), "Rootstock"),
        (b"EXSAT\x01" + bytes(20), "exSat"),
    ],
)
def test_new_opreturn_names(payload, name):
    got = classify_opret(payload)
    assert (got.category, got.key) == ("op_return", f"opret:{name}")
