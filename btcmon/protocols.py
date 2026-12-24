"""Декодеры протоколов поверх Bitcoin: Runes, Alkanes, Ordinals inscriptions, BRC-20, OP_RETURN.

Мы не индексер: нужна классификация "что это за активность", а не валидация балансов.
Источники правды: ord (runes/inscriptions), alkanes-rs (протостоны, тег 16383).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field

from .chain import (
    OP_1,
    OP_13,
    OP_16,
    OP_1NEGATE,
    OP_DEPTH,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_IF,
    OP_RETURN,
    ParseError,
    Tx,
    iter_script,
    tapscript,
)

# --- Runes --------------------------------------------------------------------------------------

RUNES_ACTIVATION_HEIGHT = 840_000
RESERVED_RUNE_BASE = 6402364363415443603228541259936211926  # имя AAAAAAAAAAAAAAAAAAAAAAAAAAA
U128_MAX = (1 << 128) - 1

TAG_BODY = 0
TAG_DIVISIBILITY = 1
TAG_FLAGS = 2
TAG_SPACERS = 3
TAG_RUNE = 4
TAG_SYMBOL = 5
TAG_PREMINE = 6
TAG_CAP = 8
TAG_AMOUNT = 10
TAG_HEIGHT_START = 12
TAG_HEIGHT_END = 14
TAG_OFFSET_START = 16
TAG_OFFSET_END = 18
TAG_MINT = 20
TAG_POINTER = 22
TAG_PROTOCOL = 16383  # protorunes/alkanes кладут протостоны сюда (нечётный → runes его игнорирует)
_KNOWN_EVEN_TAGS = {0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22}
FLAG_ETCHING = 1 << 0
FLAG_TERMS = 1 << 1
FLAG_TURBO = 1 << 2
U64_MAX = (1 << 64) - 1
_KNOWN_FLAGS = (1 << 0) | (1 << 1) | (1 << 2)  # etching | terms | turbo

GENESIS_RUNES = {(1, 0): ("UNCOMMON•GOODS", "⧉")}  # захардкожена в ord, etching-транзакции нет
# её условия из ord (сверено с ordinals.com/rune/1:0): по 1 за минт, кап без предела, окно 840 000–1 050 000
GENESIS_TERMS = {(1, 0): {"div": 0, "premine": 0, "terms": True, "cap": U128_MAX, "amount": 1,
                          "hs": 840_000, "he": 1_050_000, "os": None, "oe": None, "turbo": True}}


def decode_leb128(buf: bytes, pos: int) -> tuple[int, int]:
    """u128 LEB128 по правилам ord: >19 байт, переполнение или обрыв → ParseError (= cenotaph)."""
    n = 0
    for i in range(19):
        if pos + i >= len(buf):
            raise ParseError("unterminated varint")
        byte = buf[pos + i]
        value = byte & 0x7F
        if i == 18 and value & 0x7C:
            raise ParseError("varint overflow")
        n |= value << (7 * i)
        if not byte & 0x80:
            return n, pos + i + 1
    raise ParseError("overlong varint")


def decode_leb128_all(buf: bytes, tolerant: bool = False) -> list[int]:
    out, pos = [], 0
    while pos < len(buf):
        try:
            v, pos = decode_leb128(buf, pos)
        except ParseError:
            if tolerant:
                break
            raise
        out.append(v)
    return out


@dataclass(slots=True)
class Runestone:
    cenotaph: bool = False
    etching: bool = False
    rune: int | None = None
    spacers: int = 0
    symbol: int | None = None
    mint: tuple[int, int] | None = None
    edicts: int = 0
    protocol: list[int] = field(default_factory=list)
    # условия этчинга: заполняются только с флагом etching, условия минта — ещё и с флагом terms
    divisibility: int = 0
    premine: int = 0
    terms: bool = False
    turbo: bool = False
    cap: int | None = None
    amount: int | None = None
    height_start: int | None = None
    height_end: int | None = None
    offset_start: int | None = None
    offset_end: int | None = None


def find_runestone(tx: Tx) -> Runestone | None:
    for out in tx.vout:
        s = out.script
        if len(s) >= 2 and s[0] == OP_RETURN and s[1] == OP_13:
            # по спеке смотрим только первый подходящий output
            return _decipher(s[2:], len(tx.vout))
    return None


def _decipher(tail: bytes, n_outputs: int) -> Runestone:
    payload = bytearray()
    try:
        for _, data in iter_script(tail):
            if data is None:  # не-push опкод после OP_13
                return Runestone(cenotaph=True)
            payload += data
        ints = decode_leb128_all(bytes(payload))
    except ParseError:
        return Runestone(cenotaph=True)

    rs = Runestone()
    fields: dict[int, list[int]] = {}
    i = 0
    while i < len(ints):
        tag = ints[i]
        if tag == TAG_BODY:
            body = ints[i + 1:]
            if len(body) % 4:
                rs.cenotaph = True  # хвостовые целые вне эдиктов
            rs.edicts = len(body) // 4
            block = tx_index = 0
            for j in range(0, rs.edicts * 4, 4):
                block_delta, tx_delta, _amount, output = body[j:j + 4]
                block += block_delta
                tx_index = tx_index + tx_delta if block_delta == 0 else tx_delta
                if (block == 0 and tx_index > 0) or output > n_outputs:
                    rs.cenotaph = True
            break
        if i + 1 >= len(ints):
            rs.cenotaph = True  # тег без значения
            break
        fields.setdefault(tag, []).append(ints[i + 1])
        i += 2

    flags = fields.get(TAG_FLAGS, [0])[0]
    rs.etching = bool(flags & FLAG_ETCHING)
    if flags & ~_KNOWN_FLAGS:
        rs.cenotaph = True
    if TAG_RUNE in fields:
        rs.rune = fields[TAG_RUNE][0]
    rs.spacers = fields.get(TAG_SPACERS, [0])[0]
    if TAG_SYMBOL in fields:
        rs.symbol = fields[TAG_SYMBOL][0]
    if rs.etching:
        _etching_terms(rs, fields, flags)
    mint = fields.get(TAG_MINT)
    if mint and len(mint) >= 2:
        rs.mint = (mint[0], mint[1])
    pointer = fields.get(TAG_POINTER)
    if pointer and pointer[0] >= n_outputs:
        rs.cenotaph = True
    rs.protocol = fields.get(TAG_PROTOCOL, [])
    if any(t % 2 == 0 and t not in _KNOWN_EVEN_TAGS for t in fields):
        rs.cenotaph = True
    return rs


def _etching_terms(rs: Runestone, fields: dict[int, list[int]], flags: int) -> None:
    """Делимость, премайн и условия минта (кап, сумма, окно по высоте/смещению) — как в ord."""

    def first(tag: int, limit: int = U128_MAX) -> int | None:
        v = fields.get(tag, [None])[0]
        return v if v is not None and v <= limit else None  # высоты/смещения в ord — u64

    rs.divisibility = d if (d := first(TAG_DIVISIBILITY)) is not None and d <= 38 else 0
    rs.premine = first(TAG_PREMINE) or 0
    rs.turbo = bool(flags & FLAG_TURBO)
    rs.terms = bool(flags & FLAG_TERMS)
    if rs.terms:
        rs.cap, rs.amount = first(TAG_CAP), first(TAG_AMOUNT)
        rs.height_start, rs.height_end = first(TAG_HEIGHT_START, U64_MAX), first(TAG_HEIGHT_END, U64_MAX)
        rs.offset_start, rs.offset_end = first(TAG_OFFSET_START, U64_MAX), first(TAG_OFFSET_END, U64_MAX)


def rune_name(n: int, spacers: int = 0) -> str:
    if n == U128_MAX:
        name = "BCGDENLQRQWDSLRUGSNLBTMFIJAV"
    else:
        n += 1
        chars = []
        while n > 0:
            n, r = divmod(n - 1, 26)
            chars.append(chr(65 + r))
        name = "".join(reversed(chars))
    if not spacers:
        return name
    out = []
    for i, ch in enumerate(name):
        out.append(ch)
        if i < len(name) - 1 and (spacers >> i) & 1:
            out.append("•")
    return "".join(out)


def reserved_rune(block: int, tx: int) -> int:
    return RESERVED_RUNE_BASE + ((block << 32) | tx)


def rune_symbol(codepoint: int | None) -> str:
    # как char::from_u32 в ord: суррогат — не символ (и не кодируется в UTF-8 для state.json), руна идёт с ¤
    if codepoint is None or 0xD800 <= codepoint <= 0xDFFF:
        return "¤"
    try:
        return chr(codepoint)
    except (ValueError, OverflowError):
        return "¤"


# --- Alkanes (protorunes) -----------------------------------------------------------------------

ALKANES_PROTOCOL_TAG = 1
_PROTOSTONE_MESSAGE = 81


def _u128_chunks_to_bytes(values: list[int]) -> bytes:
    # каждое значение = 15 байт LE (16-й байт никогда не используется, см. alkanes-rs protostone.rs)
    return b"".join((v & U128_MAX).to_bytes(16, "little")[:15] for v in values)


def decode_protostones(protocol_values: list[int]) -> list[tuple[int, tuple[int, int, int] | None]]:
    """Протостоны: [(protocol_tag, (target_block, target_tx, opcode) | None)].

    Вызов контракта лежит в cellpack (поле Message=81). Протостон без Message — это перевод
    балансов (pointer/edicts), например консолидация намайненных DIESEL. Best-effort: мусор → [].
    """
    try:
        ints = decode_leb128_all(_u128_chunks_to_bytes(protocol_values), tolerant=True)
        stones: list[tuple[int, tuple[int, int, int] | None]] = []
        i = 0
        while i + 1 < len(ints):
            ptag, length = ints[i], ints[i + 1]
            if ptag == 0:  # нулевой тег = конец списка (поглощает паддинг 15-байтных чанков)
                break
            values = ints[i + 2:i + 2 + length]
            if len(values) < length:
                break
            i += 2 + length
            chunks = []
            j = 0
            while j + 1 < len(values) and values[j] != 0:
                if values[j] == _PROTOSTONE_MESSAGE:
                    chunks.append(values[j + 1])
                j += 2
            call = None
            if chunks:
                cellpack = decode_leb128_all(_u128_chunks_to_bytes(chunks), tolerant=True)
                if len(cellpack) >= 3:
                    call = (cellpack[0], cellpack[1], cellpack[2])
            stones.append((ptag, call))
        return stones
    except (OverflowError, ValueError):
        return []


# --- Inscriptions (ordinals) --------------------------------------------------------------------

BODY_KEEP = 4096  # больше для классификации не нужно (BRC-20 JSON — десятки байт)
_ENVELOPE_MARK = b"\x03ord"
_TAG_CONTENT_TYPE = b"\x01"
_TAG_PARENT = b"\x03"
_TAG_METAPROTOCOL = b"\x07"
_TAG_CONTENT_ENCODING = b"\x09"
_TAG_DELEGATE = b"\x0b"


@dataclass(slots=True)
class Inscription:
    content_type: str | None = None
    body: bytes = b""
    body_len: int = 0
    parents: list[str] = field(default_factory=list)
    delegate: str | None = None
    metaprotocol: str | None = None
    content_encoding: str | None = None


def inscription_id(value: bytes) -> str | None:
    if not 32 <= len(value) <= 36:
        return None
    return f"{value[:32][::-1].hex()}i{int.from_bytes(value[32:], 'little')}"


def find_inscriptions(tx: Tx) -> list[Inscription]:
    found: list[Inscription] = []
    for txin in tx.vin:
        if not txin.witness:
            continue
        script = tapscript(txin)
        if script is None or _ENVELOPE_MARK not in script:
            continue
        found.extend(parse_envelopes(script))
    return found


def _instructions(script: bytes) -> list[tuple[int, bytes | None]]:
    instrs: list[tuple[int, bytes | None]] = []
    try:
        for ins in iter_script(script):
            instrs.append(ins)
    except ParseError:
        pass  # разбираем то, что успели прочитать до битого места
    return instrs


def parse_envelopes(script: bytes) -> list[Inscription]:
    """OP_FALSE OP_IF "ord" ... OP_ENDIF — как в ord/src/inscriptions/envelope.rs."""
    instrs = _instructions(script)
    out = []
    i, n = 0, len(instrs)
    while i + 2 < n:
        if not (instrs[i][1] == b"" and instrs[i + 1][0] == OP_IF and instrs[i + 2][1] == b"ord"):
            i += 1
            continue
        payload: list[bytes] = []
        j = i + 3
        closed = False
        while j < n:
            op, data = instrs[j]
            if op == OP_ENDIF:
                closed = True
                break
            if data is not None:
                payload.append(data)
            elif OP_1 <= op <= OP_16:
                payload.append(bytes([op - 0x50]))
            elif op == OP_1NEGATE:
                payload.append(b"\x81")
            else:
                break  # не-push внутри envelope — ord такой envelope игнорирует
            j += 1
        if closed:
            out.append(_build_inscription(payload))
        i = max(j, i + 1)
    return out


def _build_inscription(payload: list[bytes]) -> Inscription:
    ins = Inscription()
    fields: dict[bytes, list[bytes]] = {}
    body_parts: list[bytes] | None = None
    k = 0
    while k < len(payload):
        tag = payload[k]
        if tag == b"":  # пустой push на чётной позиции = начало body
            body_parts = payload[k + 1:]
            break
        if k + 1 >= len(payload):
            break
        fields.setdefault(tag, []).append(payload[k + 1])
        k += 2
    if body_parts:
        ins.body_len = sum(len(p) for p in body_parts)
        head = bytearray()
        for part in body_parts:
            head += part
            if len(head) >= BODY_KEEP:
                break
        ins.body = bytes(head[:BODY_KEEP])
    if ct := fields.get(_TAG_CONTENT_TYPE):
        ins.content_type = ct[0].decode("utf-8", "replace")
    ins.parents = [pid for v in fields.get(_TAG_PARENT, []) if (pid := inscription_id(v))]
    if dg := fields.get(_TAG_DELEGATE):
        ins.delegate = inscription_id(dg[0])
    if mp := fields.get(_TAG_METAPROTOCOL):
        ins.metaprotocol = mp[0].decode("utf-8", "replace")
    if ce := fields.get(_TAG_CONTENT_ENCODING):
        ins.content_encoding = ce[0].decode("utf-8", "replace")
    return ins


def short_id(value: str, keep: int = 8) -> str:
    return value if len(value) <= keep * 2 + 1 else f"{value[:keep]}…{value[-keep:]}"


_BITMAP_RE = re.compile(r"^\d{1,9}\.bitmap$")
_NAME_RE = re.compile(r"^[^\s./]{1,64}\.([a-z]{2,12})$", re.IGNORECASE)
_TEXT_TYPES = ("", "text/plain", "application/json")
# on-chain строки (тикеры, протоколы, content type, имена) задаёт кто угодно. JSON-экранирование "\ud800"
# даёт одиночный суррогат: UTF-8 его не кодирует — падали бы state.json, ссылки и отправка в Discord
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
# в подписи алерта — ещё и без разметки Discord: [текст](ссылка), упоминания, код, спойлеры
_MARKUP_RE = re.compile(r"[\[\]()*`|<>@\\]")


def plain(value: object) -> str:
    """On-chain строка для ключа, state.json и URL: без управляющих символов и одиночных суррогатов.
    Разметку не трогаем — скобки бывают и в настоящих значениях (memo «USDT(TRON)»)."""
    return _CTRL_RE.sub(" ", str(value)).strip()


def clean_text(value: object, limit: int) -> str:
    """On-chain строка для подписи в алерте: ещё и без разметки Discord и «://» (голый URL стал бы ссылкой)."""
    text = _MARKUP_RE.sub(" ", plain(value)).replace("://", " ")
    return " ".join(text.split())[:limit]


def _json_obj(raw: bytes) -> dict | None:
    """JSON-объект с полем "p" (BRC-20 и прочие метапротоколы) или None. Мусор не роняет разбор."""
    text = raw.decode("utf-8", "ignore").strip()
    if not text.startswith("{"):
        return None
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):  # RecursionError — на огромной вложенности, это не ValueError
        return None
    return obj if isinstance(obj, dict) and isinstance(obj.get("p"), str) else None


def _json_fields(obj: dict) -> tuple[str, str, str]:
    proto = plain(obj["p"]).lower()[:24]
    op = plain(obj.get("op", "")).lower()[:24]
    tick = plain(obj.get("tick", ""))[:32]
    return proto, op, tick


def _json_label(proto: str, op: str, tick: str) -> str:
    return f"{clean_text(proto, 24)} {clean_text(op, 24)}" + (f" «{clean_text(tick, 32)}»" if tick else "")


def inscription_json(ins: Inscription) -> dict | None:
    ct = (ins.content_type or "").split(";")[0].strip().lower()
    if ins.body_len > BODY_KEEP or ins.content_encoding or ct not in _TEXT_TYPES:
        return None
    return _json_obj(ins.body)


def _amount(value: object) -> float | None:
    try:
        x = float(str(value).strip())
    except ValueError:
        return None
    return x if math.isfinite(x) and x >= 0 else None


def brc20_fields(obj: dict | None) -> dict | None:
    """Поля BRC-20 deploy/mint (для прогресса минта); остальное — None."""
    if obj is None:
        return None
    proto, op, tick = _json_fields(obj)
    if proto != "brc-20" or op not in ("deploy", "mint"):
        return None
    return {"op": op, "tick": tick.lower(), "amt": _amount(obj.get("amt")),
            "max": _amount(obj.get("max")), "lim": _amount(obj.get("lim"))}


def inscription_key(ins: Inscription) -> tuple[str, str, str]:
    """(category, key, label). key — максимально конкретный идентификатор для группировки."""
    ct = (ins.content_type or "").split(";")[0].strip().lower()
    if (obj := inscription_json(ins)) is not None:
        proto, op, tick = _json_fields(obj)
        if proto == "brc-20":
            tick = tick.lower()  # тикеры brc-20 регистронезависимы
            return "brc20", f"brc-20:{op}:{tick}", f"BRC-20 {clean_text(op, 24)} «{clean_text(tick, 32)}»"
        return "ord_json", f"json:{proto}:{op}:{tick.lower()}", _json_label(proto, op, tick)
    if ins.body_len <= BODY_KEEP and not ins.content_encoding and ct in _TEXT_TYPES:
        text = ins.body.decode("utf-8", "ignore").strip()
        if _BITMAP_RE.match(text):
            return "inscription", "ins:bitmap", "Bitmap"
        if m := _NAME_RE.match(text):
            tld = m.group(1).lower()
            return "inscription", f"ins:name:.{tld}", f"Имена .{tld}"
    if ins.parents:
        pid = ins.parents[0]
        return "inscription", f"ins:parent:{pid}", f"Коллекция parent {short_id(pid)}"
    if ins.delegate:
        return "inscription", f"ins:delegate:{ins.delegate}", f"Делегат {short_id(ins.delegate)}"
    if ins.metaprotocol:
        mp = plain(ins.metaprotocol)[:32]
        return "inscription", f"ins:meta:{mp.lower()}", f"Метапротокол {clean_text(mp, 32)}"
    ct = plain(ct)[:80] or "unknown"
    return "inscription", f"ins:type:{ct}", f"Inscriptions {clean_text(ct, 80)}"


# --- Прочие envelope (не ord): Tacit, Atomicals, Charms, MetaID, SHORD, Alkanes BIN… -------------

@dataclass(slots=True)
class Envelope:
    tag: bytes
    pushes: list[bytes]  # первые пуши после тега: для ключа хватает следующего (op)


_ENVELOPE_START = bytes((0x00, OP_IF))  # OP_FALSE OP_IF — дешёвый фильтр до разбора скрипта
_ENVELOPE_PUSHES = 2
# имена знакомых тегов; незнакомый читаемый тег тоже становится meta:<тег> — новый протокол виден сразу
META_NAMES = {
    "TACIT": "Tacit", "atom": "Atomicals", "spell": "Charms", "metaid": "MetaID",
    "SHORD": "SHORD", "BIN": "Alkanes BIN", "PIPE": "PIPE",
}
_TAG_RE = re.compile(rb"[A-Za-z0-9_.\-]{3,16}")
_MAGIC_RE = re.compile(rb"[A-Za-z0-9]{4,16}")
_OP_RE = re.compile(rb"[A-Za-z0-9_\-]{1,8}")


def find_envelopes(tx: Tx) -> list[Envelope]:
    """Все OP_FALSE OP_IF <тег> … во всех tapscript-входах, кроме ord (их разбирает find_inscriptions)."""
    found: list[Envelope] = []
    for txin in tx.vin:
        if not txin.witness:
            continue
        script = tapscript(txin)
        if script is None or _ENVELOPE_START not in script:
            continue
        instrs = _instructions(script)
        for i in range(len(instrs) - 2):
            tag = instrs[i + 2][1]
            if instrs[i][1] == b"" and instrs[i + 1][0] == OP_IF and tag and tag != b"ord":
                pushes: list[bytes] = []
                for _, data in instrs[i + 3:i + 3 + _ENVELOPE_PUSHES]:
                    if data is None:
                        break
                    pushes.append(data)
                found.append(Envelope(tag, pushes))
    return found


def envelope_tag(tag: bytes) -> str | None:
    """Имя протокола из тега envelope; бинарный тег (подпись, ключ, protobuf, коммитмент руны) → None."""
    if _TAG_RE.fullmatch(tag) and any(chr(c).isalpha() for c in tag):
        return tag.decode("ascii")
    # «магия»: имя, за ним байт версии и бинарь (SHORD\x01…). Байт < 0x10 — чтобы случайный бинарный
    # тег, начавшийся с 4 букв, не стал протоколом
    m = _MAGIC_RE.match(tag)
    if m and len(tag) > m.end() and tag[m.end()] < 0x10:
        return m.group().decode("ascii")
    return None


def meta_key(envelopes: list[Envelope]) -> tuple[str, str, str] | None:
    for env in envelopes:
        tag = envelope_tag(env.tag)
        if tag is None:
            continue
        op = env.pushes[0].decode("ascii") if env.pushes and _OP_RE.fullmatch(env.pushes[0]) else ""
        name = META_NAMES.get(tag, f"Envelope «{tag}»")
        return "meta", f"meta:{tag}" + (f":{op}" if op else ""), f"{name} {op}".strip()
    return None


# --- OP_NET -------------------------------------------------------------------------------------

# метка вызова контракта из CalldataGenerator (@btc-vision/transaction): OP_DEPTH OP_1 OP_NUMEQUAL OP_IF <"op">.
# На mainnet не сверено (за 12 блоков ноль) — по исходникам
_OPNET_MARK = bytes((OP_DEPTH, OP_1, 0x9C, OP_IF, 0x02)) + b"op"


def opnet_key(tx: Tx) -> tuple[str, str, str] | None:
    for txin in tx.vin:
        if not txin.witness:
            continue
        script = tapscript(txin)
        if script is None:
            continue
        at = script.find(_OPNET_MARK)
        if at < 0:
            continue
        # перед меткой: OP_HASH160 <hash160(contractSecret)> OP_EQUALVERIFY — по нему вызовы одного контракта
        if at >= 23 and script[at - 23] == OP_HASH160 and script[at - 22] == 20 and script[at - 1] == OP_EQUALVERIFY:
            contract = script[at - 21:at - 1].hex()
            return "opnet", f"opnet:{contract}", f"OP_NET контракт {contract[:8]}…"
        return "opnet", "opnet:other", "OP_NET"
    return None


# --- OP_RETURN ----------------------------------------------------------------------------------

_OPRETURN_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"omni", "Omni Layer"),
    (b"bbn1", "Babylon staking"),
    (b"X2", "Stacks"),
    (b"CORE", "Core DAO"),
    (b"SAT+", "Core DAO"),
    (b"RSKT", "Rootstock"),
    (b"EXSAT", "exSat"),
    (b"\x89PNG", "PNG-картинки"),
    (b"\xff\xd8\xff", "JPEG-картинки"),
    (b"GIF8", "GIF-картинки"),
    (b"RIFF", "WEBP/RIFF"),
    (b"%PDF", "PDF"),
)
# «магия» протоколов, что пишут и в envelope, и в OP_RETURN: один протокол — один ключ meta:<тег>
_META_MAGIC = (b"SHORD",)
_PIPE_OPS = {b"D": "deploy", b"M": "mint", b"T": "transfer"}
# типы сообщений counterparty-core (ID из messages/*.py); 20–23 — разновидности issuance
XCP_TYPES = {
    0: "send", 2: "enhanced_send", 3: "mpma", 4: "sweep", 10: "order", 11: "btcpay", 12: "dispenser",
    13: "dispense", 20: "issuance", 21: "issuance", 22: "issuance", 23: "issuance", 30: "broadcast",
    50: "dividend", 70: "cancel", 90: "fairminter", 91: "fairmint", 100: "utxo", 101: "attach",
    102: "detach", 110: "destroy",
}


def opreturn_pushes(script: bytes) -> list[bytes]:
    """Пуши после OP_RETURN по отдельности (PIPE различает поля по пушам); малые числа — одним байтом."""
    out: list[bytes] = []
    try:
        for op, d in iter_script(script[1:]):
            if d is not None:
                out.append(d)
            elif OP_1 <= op <= OP_16:
                out.append(bytes([op - 0x50]))
    except ParseError:
        pass
    return out


def opreturn_payload(script: bytes) -> bytes:
    return b"".join(opreturn_pushes(script))


def _arc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def is_counterparty(payload: bytes, tx: Tx) -> bool:
    # Counterparty шифрует данные ARC4 ключом = txid первого входа (display-порядок байт)
    if len(payload) < 8 or not tx.vin:
        return False
    return _arc4(tx.vin[0].prev_txid[::-1], payload[:8]) == b"CNTRPRTY"


def counterparty_type(payload: bytes, tx: Tx) -> int | None:
    if len(payload) < 9 or not is_counterparty(payload, tx):
        return None
    data = _arc4(tx.vin[0].prev_txid[::-1], payload)[8:]
    # ID сообщения: 1 байт (1..255), а 0 и старые сообщения — 4 байта big-endian (messagetype.py)
    if data[0]:
        return data[0]
    return int.from_bytes(data[:4], "big") if len(data) >= 4 else None


# THORChain/Maya: функции memo и короткие имена активов — dev.thorchain.org/concepts/memo-length-reduction
_THOR_OPS = {
    "SWAP": "swap", "S": "swap", "=": "swap", "=<": "swap", "=>": "swap",
    "OUT": "out", "REFUND": "refund", "TRADE+": "trade", "TRADE-": "trade",
    "ADD": "add", "+": "add", "A": "add", "WITHDRAW": "withdraw", "-": "withdraw", "WD": "withdraw",
    "LOAN+": "loan", "LOAN-": "loan", "SECURE+": "secure", "SECURE-": "secure", "DONATE": "donate", "D": "donate",
    "BOND": "bond", "UNBOND": "bond", "LEAVE": "bond", "NOOP": "noop",
}
_THOR_SHORT = {
    "R": "THOR.RUNE", "RUNE": "THOR.RUNE", "A": "AVAX.AVAX", "B": "BTC.BTC", "C": "BCH.BCH", "D": "DOGE.DOGE",
    "E": "ETH.ETH", "F": "BASE.ETH", "G": "GAIA.ATOM", "L": "LTC.LTC", "N": "BNB.BNB", "P": "POL.POL",
    "S": "BSC.BNB", "TR": "TRON.TRX", "X": "XRP.XRP",
}
_THOR_LABELS = {
    "out": "выплата", "refund": "возврат", "trade": "trade-аккаунт", "add": "добавление ликвидности",
    "withdraw": "вывод ликвидности", "loan": "займ", "secure": "secured-актив", "donate": "донат в пул",
    "bond": "бонд ноды", "noop": "noop",
}
_ASSET_RE = re.compile(r"[A-Z0-9]+[./~\-][A-Z0-9.\-]+")
_HASH_RE = re.compile(r"[0-9A-Fa-f]{32,}")


def _thor_asset(raw: str) -> str | None:
    s = raw.strip().upper()
    if s in _THOR_SHORT:
        return _THOR_SHORT[s]
    if "." in s:
        s = s.split("-")[0]  # ETH.USDT-0XDAC… → ETH.USDT: адрес контракта в ключе не нужен
    return s[:24] if _ASSET_RE.fullmatch(s) else None


def swap_memo(payload: bytes) -> tuple[str, str] | None:
    """(ключ, подпись) memo свопа: THORChain/Maya, LI.FI, «to:АКТИВ:адрес» обменников; иначе None."""
    if payload[:6].lower() == b"=|lifi":
        return "swap:lifi", "Своп LI.FI"
    try:
        text = payload.decode("ascii")
    except UnicodeDecodeError:
        return None
    parts = text.split(":")
    if len(parts) < 2 or not text.isprintable():
        return None
    op, arg = parts[0].strip().upper(), parts[1].strip()
    if op == "TO" and len(parts) >= 3 and arg and parts[2].strip():
        return f"swap:to:{arg[:24]}", f"Обмен → {arg[:24]}"
    kind = _THOR_OPS.get(op)
    if kind == "swap":
        asset = _thor_asset(arg)
        return (f"swap:thor:swap:{asset}", f"Своп THORChain/Maya → {asset}") if asset else None
    if kind in ("out", "refund"):
        ok = bool(_HASH_RE.fullmatch(arg))  # хэш входящей tx, которую THORChain исполнил или вернул
    elif kind in ("add", "withdraw", "donate", "loan"):
        ok = _thor_asset(arg) is not None
    elif kind is not None:  # trade/secure/bond/noop: дальше адрес владельца
        ok = len(arg) >= 8
    else:
        return None
    return (f"swap:thor:{kind}", f"THORChain/Maya: {_THOR_LABELS[kind]}") if ok else None


def classify_opreturn(script: bytes, tx: Tx) -> tuple[str, str, str]:
    """(категория, ключ, подпись) tx, чей главный признак — OP_RETURN."""
    pushes = opreturn_pushes(script)
    payload = b"".join(pushes)
    for prefix, name in _OPRETURN_PREFIXES:
        if payload.startswith(prefix):
            return "op_return", f"opret:{name}", f"OP_RETURN {name}"
    if (xcp := counterparty_type(payload, tx)) is not None:
        name = XCP_TYPES.get(xcp, f"t{xcp}")
        return "stamps", f"xcp:{name}", f"Counterparty {name}"
    for magic in _META_MAGIC:
        if payload.startswith(magic) and len(payload) > len(magic) and payload[len(magic)] < 0x10:
            tag = magic.decode("ascii")
            return "meta", f"meta:{tag}", META_NAMES.get(tag, tag)
    if len(pushes) >= 2 and pushes[0] == b"P" and pushes[1] in _PIPE_OPS:
        op = _PIPE_OPS[pushes[1]]
        return "meta", f"meta:PIPE:{op}", f"PIPE {op}"
    # JSON метапротоколов бывает и в OP_RETURN; потолок длины — чтобы не разбирать 100 КБ мусора
    if len(payload) <= BODY_KEEP and (obj := _json_obj(payload)) is not None:
        proto, op, tick = _json_fields(obj)
        return "ord_json", f"opjson:{proto}:{op}:{tick.lower()}", _json_label(proto, op, tick) + " (OP_RETURN)"
    if (swap := swap_memo(payload)) is not None:
        return "swaps", swap[0], swap[1]
    key, label = opreturn_key(payload, tx)
    return "op_return", key, label


def opreturn_key(payload: bytes, tx: Tx) -> tuple[str, str]:
    for prefix, name in _OPRETURN_PREFIXES:
        if payload.startswith(prefix):
            return f"opret:{name}", f"OP_RETURN {name}"
    if is_counterparty(payload, tx):
        return "opret:Counterparty", "OP_RETURN Counterparty"
    if not payload:
        return "opret:empty", "OP_RETURN (пустой)"
    head = payload[:4]
    if len(head) >= 3 and all(32 <= c < 127 for c in head):
        tag = head.decode("ascii")
    else:
        tag = "0x" + head.hex()
    size = " >83B" if len(payload) > 83 else ""  # после Core v30 крупные OP_RETURN стали стандартными
    return f"opret:{tag}{size}", f"OP_RETURN «{tag}»{size}"
