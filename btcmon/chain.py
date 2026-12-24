"""Разбор сырых блоков/транзакций Bitcoin, скриптов и адресов. Только stdlib."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Iterator

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51
OP_13 = 0x5D
OP_16 = 0x60
OP_IF = 0x63
OP_ENDIF = 0x68
OP_RETURN = 0x6A
OP_DEPTH = 0x74
OP_OVER = 0x78
OP_PICK = 0x79
OP_SWAP = 0x7C
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_RIPEMD160 = 0xA6
OP_SHA1 = 0xA7
OP_SHA256 = 0xA8
OP_HASH160 = 0xA9
OP_HASH256 = 0xAA
OP_CODESEPARATOR = 0xAB
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKMULTISIG = 0xAE
OP_CHECKMULTISIGVERIFY = 0xAF

_COINBASE_PREV = bytes(32)
_P2A_SCRIPT = bytes.fromhex("51024e73")  # pay-to-anchor


class ParseError(ValueError):
    """Битые или обрезанные данные блока/скрипта."""


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def read_varint(b: bytes, pos: int) -> tuple[int, int]:
    first = b[pos]
    if first < 0xFD:
        return first, pos + 1
    if first == 0xFD:
        return int.from_bytes(b[pos + 1:pos + 3], "little"), pos + 3
    if first == 0xFE:
        return int.from_bytes(b[pos + 1:pos + 5], "little"), pos + 5
    return int.from_bytes(b[pos + 1:pos + 9], "little"), pos + 9


@dataclass(slots=True)
class TxIn:
    prev_txid: bytes  # внутренний порядок байт (как в сериализации), не display-hex
    prev_vout: int
    script_sig: bytes
    sequence: int
    witness: list[bytes] = field(default_factory=list)

    @property
    def is_coinbase(self) -> bool:
        return self.prev_txid == _COINBASE_PREV and self.prev_vout == 0xFFFFFFFF


@dataclass(slots=True)
class TxOut:
    value: int
    script: bytes


@dataclass(slots=True)
class Tx:
    txid: str
    version: int
    vin: list[TxIn]
    vout: list[TxOut]
    locktime: int
    weight: int

    @property
    def vsize(self) -> float:
        # mempool.space отдаёт vsize как weight/4 без округления — держим ту же шкалу
        return self.weight / 4

    @property
    def is_coinbase(self) -> bool:
        return len(self.vin) == 1 and self.vin[0].is_coinbase


def parse_tx(b: bytes, pos: int = 0) -> tuple[Tx, int]:
    try:
        return _parse_tx(b, pos)
    except IndexError as e:
        raise ParseError(f"обрезанная транзакция на смещении {pos}") from e


def _parse_tx(b: bytes, pos: int) -> tuple[Tx, int]:
    start = pos
    version = int.from_bytes(b[pos:pos + 4], "little", signed=True)
    pos += 4
    segwit = b[pos] == 0 and b[pos + 1] == 1  # BIP144 marker+flag
    if segwit:
        pos += 2
    n_in, pos = read_varint(b, pos)
    vin: list[TxIn] = []
    for _ in range(n_in):
        prev = b[pos:pos + 32]
        prev_vout = int.from_bytes(b[pos + 32:pos + 36], "little")
        pos += 36
        slen, pos = read_varint(b, pos)
        script_sig = b[pos:pos + slen]
        pos += slen
        seq = int.from_bytes(b[pos:pos + 4], "little")
        pos += 4
        vin.append(TxIn(prev, prev_vout, script_sig, seq))
    n_out, pos = read_varint(b, pos)
    vout: list[TxOut] = []
    for _ in range(n_out):
        value = int.from_bytes(b[pos:pos + 8], "little")
        pos += 8
        slen, pos = read_varint(b, pos)
        vout.append(TxOut(value, b[pos:pos + slen]))
        pos += slen
    wit_start = pos
    if segwit:
        for txin in vin:
            n_items, pos = read_varint(b, pos)
            items = []
            for _ in range(n_items):
                ilen, pos = read_varint(b, pos)
                items.append(b[pos:pos + ilen])
                pos += ilen
            txin.witness = items
    wit_end = pos
    locktime = int.from_bytes(b[pos:pos + 4], "little")
    pos += 4
    if pos > len(b):
        raise ParseError("обрезанная транзакция")
    total_size = pos - start
    if segwit:
        stripped = b[start:start + 4] + b[start + 6:wit_start] + b[wit_end:pos]
    else:
        stripped = b[start:pos]
    weight = len(stripped) * 3 + total_size
    txid = sha256d(stripped)[::-1].hex()
    return Tx(txid, version, vin, vout, locktime, weight), pos


def parse_block(raw: bytes) -> list[Tx]:
    if len(raw) < 81:
        raise ParseError("блок короче заголовка")
    try:
        n, pos = read_varint(raw, 80)
    except IndexError as e:
        raise ParseError("обрезанный блок") from e
    txs = []
    for _ in range(n):
        tx, pos = parse_tx(raw, pos)
        txs.append(tx)
    return txs


def iter_script(script: bytes) -> Iterator[tuple[int, bytes | None]]:
    """Отдаёт (opcode, data): data — содержимое пуша (b'' для OP_0), None для не-push опкодов."""
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if op > OP_PUSHDATA4:
            yield op, None
            continue
        if op < OP_PUSHDATA1:
            size = op
        elif op == OP_PUSHDATA1:
            if i + 1 > n:
                raise ParseError("обрезанный PUSHDATA1")
            size = script[i]
            i += 1
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                raise ParseError("обрезанный PUSHDATA2")
            size = int.from_bytes(script[i:i + 2], "little")
            i += 2
        else:
            if i + 4 > n:
                raise ParseError("обрезанный PUSHDATA4")
            size = int.from_bytes(script[i:i + 4], "little")
            i += 4
        if i + size > n:
            raise ParseError("обрезанный push")
        yield op, script[i:i + size]
        i += size


def script_type(s: bytes) -> str:
    n = len(s)
    if n == 25 and s[0] == 0x76 and s[1] == 0xA9 and s[2] == 0x14 and s[23] == 0x88 and s[24] == OP_CHECKSIG:
        return "p2pkh"
    if n == 23 and s[0] == 0xA9 and s[1] == 0x14 and s[22] == OP_EQUAL:
        return "p2sh"
    if n == 22 and s[0] == OP_0 and s[1] == 0x14:
        return "p2wpkh"
    if n == 34 and s[0] == OP_0 and s[1] == 0x20:
        return "p2wsh"
    if n == 34 and s[0] == OP_1 and s[1] == 0x20:
        return "p2tr"
    if s == _P2A_SCRIPT:
        return "p2a"
    if n >= 1 and s[0] == OP_RETURN:
        return "op_return"
    if (n == 35 and s[0] == 0x21 and s[34] == OP_CHECKSIG) or (n == 67 and s[0] == 0x41 and s[66] == OP_CHECKSIG):
        return "p2pk"
    if n >= 37 and s[-1] == OP_CHECKMULTISIG and OP_1 <= s[0] <= OP_16 and OP_1 <= s[-2] <= OP_16:
        return "p2ms"
    if 4 <= n <= 42 and OP_1 <= s[0] <= OP_16 and s[1] + 2 == n:
        return "witness_unknown"
    return "nonstandard"


def is_control_block(item: bytes) -> bool:
    n = len(item)
    return n >= 33 and (n - 33) % 32 == 0 and (n - 33) // 32 <= 128 and (item[0] & 0xFE) == 0xC0


def strip_annex(witness: list[bytes]) -> list[bytes]:
    if len(witness) >= 2 and witness[-1][:1] == b"\x50":
        return witness[:-1]
    return witness


def tapscript(txin: TxIn) -> bytes | None:
    """Скрипт листа taproot при script-path spend (там живут envelope'ы inscriptions)."""
    w = strip_annex(txin.witness)
    if len(w) >= 2 and is_control_block(w[-1]):
        return w[-2]
    return None


def input_type(txin: TxIn) -> str:
    """Тип входа по форме witness/scriptSig (prevout'ов у нас нет — это эвристика)."""
    if txin.is_coinbase:
        return "coinbase"
    w, ss = txin.witness, txin.script_sig
    if not w:
        if not ss:
            return "unknown"
        try:
            pushes = [d for _, d in iter_script(ss)]
        except ParseError:
            return "nonstandard"
        if len(pushes) == 2 and pushes[1] is not None and len(pushes[1]) in (33, 65):
            return "p2pkh"
        if len(pushes) == 1:
            return "p2pk"
        return "p2sh"
    if ss:
        if len(ss) == 23 and ss[:3] == b"\x16\x00\x14":
            return "p2sh-p2wpkh"
        if len(ss) == 35 and ss[:3] == b"\x22\x00\x20":
            return "p2sh-p2wsh"
        return "p2sh-witness"
    items = strip_annex(w)
    if len(items) == 1 and len(items[0]) in (64, 65):
        return "p2tr-key"
    if len(items) == 2 and len(items[1]) == 33 and items[1][0] in (2, 3):
        return "p2wpkh"
    if len(items) >= 2 and is_control_block(items[-1]):
        return "p2tr-script"
    return "p2wsh"


# --- адреса -------------------------------------------------------------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


def _b58check(payload: bytes) -> str:
    data = payload + sha256d(payload)[:4]
    num = int.from_bytes(data, "big")
    out = []
    while num:
        num, r = divmod(num, 58)
        out.append(_B58[r])
    pad = len(data) - len(data.lstrip(b"\0"))
    return "1" * pad + "".join(reversed(out))


def _polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _convertbits(data: bytes, frombits: int, tobits: int) -> list[int]:
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def _segwit_address(hrp: str, version: int, program: bytes) -> str:
    data = [version] + _convertbits(program, 8, 5)
    const = 1 if version == 0 else _BECH32M_CONST
    expanded = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    polymod = _polymod(expanded + data + [0] * 6) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32[d] for d in data + checksum)


def script_address(s: bytes, hrp: str = "bc") -> str | None:
    t = script_type(s)
    if t == "p2pkh":
        return _b58check(b"\x00" + s[3:23])
    if t == "p2sh":
        return _b58check(b"\x05" + s[2:22])
    if t in ("p2wpkh", "p2wsh"):
        return _segwit_address(hrp, 0, s[2:])
    if t in ("p2tr", "p2a", "witness_unknown"):
        return _segwit_address(hrp, s[0] - 0x50, s[2:])
    return None


def describe_script(s: bytes) -> str:
    """Адрес, если есть, иначе короткое описание скрипта — для отображения в алертах."""
    addr = script_address(s)
    if addr:
        return addr
    return f"{script_type(s)}:{s[:12].hex()}"
