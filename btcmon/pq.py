"""Пост-квантовые замки — распознаём так же, как mempool.space помечает их Post-Quantum (с 5.12.2026).

Порт postQuantumScheme из mempool/mempool (frontend/src/app/shared/script.utils.ts, PR #7035):

* Binohash-семейство — FindAndDelete в OP_CHECKMULTISIG над пулом «пустых» DER-подписей и
  одноразовые хеш-секреты: PQB v1 / PQB (Fireblocks Labs), QSB (StarkWare), Binohash
  (PoC Робина Линуса и прочие варианты);
* PQSB (Espresso Systems) — хеш-коммитменты и раунды подбора подписи: OP_CODESEPARATOR и
  проверка длины подписи через OP_SIZE.

Всё работает на сегодняшнем консенсусе, без софтфорка. Голый замок виден прямо в выходе; замок
в P2WSH/P2SH/tapscript — только при трате, когда раскрывается скрипт. Трату голого замка по самой
транзакции не узнать (скрипт лежит в prevout) — для неё Analyzer берёт флаг из сводки блока.
"""

from __future__ import annotations

import hashlib

from .chain import (
    OP_1,
    OP_16,
    OP_CHECKMULTISIG,
    OP_CHECKMULTISIGVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_CODESEPARATOR,
    OP_DEPTH,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_HASH256,
    OP_OVER,
    OP_PICK,
    OP_PUSHDATA1,
    OP_PUSHDATA2,
    OP_PUSHDATA4,
    OP_RETURN,
    OP_RIPEMD160,
    OP_SHA1,
    OP_SHA256,
    OP_SIZE,
    OP_SWAP,
    Tx,
    TxIn,
    tapscript,
)

SCHEME_LABELS = {"pqb-v1": "PQB v1", "pqb": "PQB", "qsb": "QSB", "binohash": "Binohash", "pqsb": "PQSB"}
ROLE_LABELS = {"spend": "трата замка", "lock": "новый замок"}
FAQ_URL = "https://mempool.space/docs/faq#what-is-a-post-quantum-output"
MEMPOOL_FLAG = 1 << 15  # TransactionFlags.post_quantum в сводках блоков mempool.space

# пороги — один в один как у mempool, чтобы метки совпадали с их Goggles
_MIN_POOL = 50
_MIN_COMMITMENTS = 8
_DUMMY_MIN, _DUMMY_MAX = 9, 12
_PUZZLE_REACH = 3
_COMMITMENT = 20
_ROUND_LEN = 14
_ROUND_TAIL = bytes((OP_OVER, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY))
_STRUCTURAL_MIN = 1000
_MIN_PUSH20 = 20
_HASH_OPS = frozenset({OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256})

# sha256 замка PQB с обнулёнными 20-байтными push'ами (хеши секретов у каждого замка свои)
_PQB_VERSIONS = {
    "f298beb86ad45a0c210e52a93bd1cf45d145899af88d8909f06840a60024d99b": "pqb-v1",
    "865784170f34ad43f37fb9a7dbc6503dbec16acd9ad5c2d646a46bf1997aae69": "pqb-pre-v1",
    "3fac9df42fc765b3b3bc220a520c1a5657f1143f51893edba6a01bfc63c79112": "pqb-pre-v1",
}

_Op = tuple[int, bytes | None]


def describe(scheme: str, role: str) -> str:
    """"PQSB · трата замка" — для мест, где слово Post-Quantum уже есть."""
    return f"{SCHEME_LABELS.get(scheme, 'схема не распознана')} · {ROLE_LABELS[role]}"


def label(scheme: str, role: str) -> str:
    return f"Post-Quantum {describe(scheme, role)}"


def script_scheme(script: bytes) -> str | None:
    """Схема пост-квантового замка (pqb-v1, pqb, qsb, binohash, pqsb), если скрипт — такой замок."""
    n = len(script)
    if n < _ROUND_LEN or script[0] == OP_RETURN:
        return None
    maybe_binohash = n >= _MIN_POOL * _DUMMY_MIN
    round_tail = _ROUND_TAIL in script
    maybe_structural = n >= _STRUCTURAL_MIN
    if not (maybe_binohash or round_tail or maybe_structural):
        return None  # дешёвый отсев: почти все скрипты в блоке заканчиваются здесь
    ops = _parse(script)

    def pqsb() -> bool:
        return (round_tail and _has_pqsb_round(ops)) or (maybe_structural and _is_structural_pqsb(ops))

    variant = _binohash_variant(script, ops) if maybe_binohash else None
    if variant is not None:
        if variant in ("pqb-v1", "qsb"):
            return variant
        if variant in ("pqb", "pqb-pre-v1"):
            return "pqb"
        # голые legacy-замки PQSB тоже держат пулы Binohash, но с раундами OP_CODESEPARATOR + OP_SIZE
        return "pqsb" if pqsb() else "binohash"
    return "pqsb" if pqsb() else None


def input_scheme(txin: TxIn) -> str | None:
    """Схема замка, который тратит вход, если его скрипт раскрыт в самой трате:
    P2WSH и P2SH-P2WSH (последний элемент witness), tapscript (лист), P2SH (последний push scriptSig)."""
    if txin.witness:
        found = script_scheme(txin.witness[-1])
        if found is None and (leaf := tapscript(txin)) is not None:
            found = script_scheme(leaf)
        return found
    if len(txin.script_sig) >= _ROUND_LEN:
        ops = _parse(txin.script_sig)
        if ops and ops[-1][1]:
            return script_scheme(ops[-1][1])
    return None


def tx_scheme(tx: Tx) -> tuple[str, str] | None:
    """(схема, роль): "spend" — tx тратит пост-квантовый замок, "lock" — создаёт голый замок."""
    for txin in tx.vin:
        if not txin.is_coinbase and (scheme := input_scheme(txin)):
            return scheme, "spend"
    for txout in tx.vout:
        if scheme := script_scheme(txout.script):
            return scheme, "lock"
    return None


# --- разбор и признаки (структура функций повторяет оригинал на TypeScript) ------------------------

def _parse(script: bytes) -> list[_Op]:
    """Опкоды как у mempool: обрезанный push молча обрывает разбор (без исключения)."""
    ops: list[_Op] = []
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if 0 < op <= OP_PUSHDATA4:
            size = op
            if op == OP_PUSHDATA1:
                if i + 1 > n:
                    break
                size = script[i]
                i += 1
            elif op == OP_PUSHDATA2:
                if i + 2 > n:
                    break
                size = int.from_bytes(script[i:i + 2], "little")
                i += 2
            elif op == OP_PUSHDATA4:
                if i + 4 > n:
                    break
                size = int.from_bytes(script[i:i + 4], "little")
                i += 4
            if i + size > n:
                break
            ops.append((op, script[i:i + size]))
            i += size
        else:
            ops.append((op, None))
    return ops


def _at(ops: list[_Op], i: int) -> _Op | None:
    # как ops[i] в JS: за границами — "нет", а не элемент с конца
    return ops[i] if 0 <= i < len(ops) else None


def _is(op: _Op | None, code: int) -> bool:
    return op is not None and op[1] is None and op[0] == code


def _small_num(op: _Op | None, max_push: int) -> int | None:
    if op is None:
        return None
    code, data = op
    if data is None:
        return code - OP_1 + 1 if OP_1 <= code <= OP_16 else None
    if not 1 <= len(data) <= max_push:
        return None
    return int.from_bytes(data, "little")


def _is_dummy_sig(op: _Op) -> bool:
    data = op[1]
    return (
        data is not None and _DUMMY_MIN <= len(data) <= _DUMMY_MAX
        and data[0] == 0x30 and data[1] == len(data) - 3 and data[2] == 0x02
    )


def _masked_sha256(script: bytes) -> str:
    masked = bytearray(script)
    i, n = 0, len(masked)
    while i < n:
        op = masked[i]
        i += 1
        if op == 0 or op > OP_PUSHDATA4:
            continue
        size = op
        if op == OP_PUSHDATA1:
            if i + 1 > n:
                break
            size = masked[i]
            i += 1
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                break
            size = int.from_bytes(masked[i:i + 2], "little")
            i += 2
        elif op == OP_PUSHDATA4:
            if i + 4 > n:
                break
            size = int.from_bytes(masked[i:i + 4], "little")
            i += 4
        if size == _COMMITMENT:
            end = min(i + _COMMITMENT, n)
            masked[i:end] = bytes(end - i)
        i += size
    return hashlib.sha256(masked).hexdigest()


def _binohash_variant(script: bytes, ops: list[_Op]) -> str | None:
    # 1. пулы dummy-подписей: серии минимальных DER, между ними допустимы 20-байтные коммитменты и OP_1
    pool = run = 0
    for op in ops:
        if _is_dummy_sig(op):
            run += 1
        elif not ((op[1] is not None and len(op[1]) == _COMMITMENT) or _is(op, OP_1)):
            if run >= _MIN_POOL // 2:
                pool += run
            run = 0
    if run >= _MIN_POOL // 2:
        pool += run
    if pool < _MIN_POOL:
        return None

    # 2. раунды дайджеста (CHECKMULTISIG по ≥2 ключам), 3. хеш-коммитменты, 4. пазл
    digest_round = False
    commitments = sha1_commitments = 0
    hash_to_sig = size_puzzle = False
    for i, (code, data) in enumerate(ops):
        if data is not None:
            continue
        if code in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
            count = _small_num(_at(ops, i - 1), 1)
            if count is not None and count >= 2:
                digest_round = True
        if code in _HASH_OPS:
            if _is(_at(ops, i + 1), OP_EQUALVERIFY):
                commitments += 1
                if code == OP_SHA1:
                    sha1_commitments += 1
            if not hash_to_sig:
                hash_to_sig = any(
                    _is(_at(ops, i + k), OP_CHECKSIG) or _is(_at(ops, i + k), OP_CHECKSIGVERIFY)
                    for k in range(1, _PUZZLE_REACH + 1)
                )
        if not size_puzzle and code == OP_SIZE:
            nxt = _at(ops, i + 1)
            size_puzzle = nxt is not None and nxt[1] is not None and _is(_at(ops, i + 2), OP_EQUALVERIFY)
    if not digest_round or commitments < _MIN_COMMITMENTS or not (hash_to_sig or size_puzzle):
        return None

    first, op3 = _at(ops, 0), _at(ops, 3)
    if (
        first is not None and first[1] is not None
        and _is(_at(ops, 1), OP_OVER) and _is(_at(ops, 2), OP_CHECKSIGVERIFY)
        and op3 is not None and op3[1] is None and op3[0] in _HASH_OPS
        and _is(_at(ops, 4), OP_SWAP) and _is(_at(ops, 5), OP_CHECKSIGVERIFY)
    ):
        return "qsb"
    if _is(first, OP_DEPTH) and _is(_at(ops, 2), OP_EQUALVERIFY):
        if hash_to_sig and sha1_commitments > 0:
            return _PQB_VERSIONS.get(_masked_sha256(script), "pqb")
        if size_puzzle and not hash_to_sig:
            return "poc"
    return "unknown"


def _has_pqsb_round(ops: list[_Op]) -> bool:
    """Раунд PQSB: OVER <n> PICK CHECKSIGVERIFY <n> PICK SIZE <len> EQUALVERIFY OVER CHECKSIGVERIFY
    CODESEPARATOR CHECKSIGVERIFY CHECKSIGVERIFY."""
    for i in range(len(ops) - _ROUND_LEN + 1):
        if (
            _is(ops[i], OP_OVER) and _small_num(ops[i + 1], 2) is not None and _is(ops[i + 2], OP_PICK)
            and _is(ops[i + 3], OP_CHECKSIGVERIFY) and _small_num(ops[i + 4], 2) is not None
            and _is(ops[i + 5], OP_PICK) and _is(ops[i + 6], OP_SIZE) and _small_num(ops[i + 7], 2) is not None
            and _is(ops[i + 8], OP_EQUALVERIFY) and _is(ops[i + 9], OP_OVER)
            and _is(ops[i + 10], OP_CHECKSIGVERIFY) and _is(ops[i + 11], OP_CODESEPARATOR)
            and _is(ops[i + 12], OP_CHECKSIGVERIFY) and _is(ops[i + 13], OP_CHECKSIGVERIFY)
        ):
            return True
    return False


def _is_structural_pqsb(ops: list[_Op]) -> bool:
    """Форма PQSB без точного раунда: ≥20 хеш-коммитментов, OP_CODESEPARATOR, SIZE <n> EQUALVERIFY и
    CHECK(MULTI)SIGVERIFY. Длину скрипта (≥1000 байт) проверяет вызывающий."""
    push20 = 0
    separator = size_check = sig_verify = False
    for i, (code, data) in enumerate(ops):
        if data is not None:
            if len(data) == _COMMITMENT:
                push20 += 1
        elif code == OP_CODESEPARATOR:
            separator = True
        elif code in (OP_CHECKSIGVERIFY, OP_CHECKMULTISIGVERIFY):
            sig_verify = True
        elif code == OP_SIZE and _small_num(_at(ops, i + 1), 2) is not None and _is(_at(ops, i + 2), OP_EQUALVERIFY):
            size_check = True
    return push20 >= _MIN_PUSH20 and separator and size_check and sig_verify
