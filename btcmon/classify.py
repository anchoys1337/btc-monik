"""Классификация транзакции: категория, ключ активности (что именно), отпечаток формы tx."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from . import pq
from .chain import Tx, input_type, script_type
from .protocols import (
    ALKANES_PROTOCOL_TAG,
    RUNES_ACTIVATION_HEIGHT,
    Runestone,
    brc20_fields,
    classify_opreturn,
    decode_protostones,
    find_envelopes,
    find_inscriptions,
    find_runestone,
    inscription_json,
    inscription_key,
    meta_key,
    opnet_key,
)

CATEGORY_LABELS = {
    "post_quantum": "Post-Quantum",
    "runes": "Runes",
    "alkanes": "Alkanes",
    "inscription": "Inscriptions",
    "brc20": "BRC-20",
    "ord_json": "JSON-метапротоколы",
    "stamps": "Stamps/Counterparty",
    "meta": "Метапротоколы (envelope)",
    "opnet": "OP_NET",
    "swaps": "Свопы/мосты",
    "op_return": "OP_RETURN",
    "coinjoin": "CoinJoin",
    "consolidation": "Консолидации",
    "batch": "Батч-выплаты",
    "payment": "Обычные платежи",
}
# "обычный" трафик: однородность здесь ищем по отпечаткам, а не по ключам протоколов
GENERIC_CATEGORIES = frozenset({"payment", "consolidation", "batch", "coinjoin"})

DUST_EXACT_MAX = 20_000  # мелкие номиналы (330/546/600/10000) — подпись ботов и протоколов, держим точными
_COINJOIN_MIN_VALUE = 50_000

# косметика для подписей: genesis-алкан и конвенциональный опкод минта у free-mint контрактов
KNOWN_ALKANES = {(2, 0): "DIESEL"}
ALKANES_OPCODES = {77: "mint"}


@dataclass(slots=True)
class TxInfo:
    txid: str
    category: str
    key: str
    label: str
    vsize: float
    fingerprint: str
    recipients: tuple[bytes, ...]
    inscriptions: int = 0
    rune_mint: tuple[int, int] | None = None
    pq: tuple[str, str] | None = None  # (схема, роль) пост-квантового замка
    swap_value: int = 0  # свопы: сумма vout[0] (вход в хранилище THORChain / выплата пользователю)
    brc20: dict | None = None  # BRC-20 deploy/mint: {op, tick, amt, max, lim} — для прогресса минта


def classify(tx: Tx, height: int) -> TxInfo:
    out_types = [script_type(o.script) for o in tx.vout]
    in_types = [input_type(i) for i in tx.vin]
    found: tuple[str, str, str] | None = None
    rune_mint = None
    brc20 = None
    # envelope'ы бывают только в taproot script-path входах — дешёвый фильтр
    script_path = "p2tr-script" in in_types

    # пост-квантовые замки — первыми: редкое и самое конкретное, что может быть в tx
    pq_found = pq.tx_scheme(tx)
    if pq_found is not None:
        found = _pq_key(*pq_found)

    if found is None and height >= RUNES_ACTIVATION_HEIGHT:
        rs = find_runestone(tx)
        if rs is not None:
            # деплой Alkanes: протостон + WASM контракта в envelope BIN той же tx
            if rs.protocol and script_path and any(e.tag == b"BIN" for e in find_envelopes(tx)):
                found = ("alkanes", "alkanes:deploy", "Alkanes деплой контракта")
            else:
                found = _runes_key(rs)
            if found[1].startswith("runes:mint:"):
                rune_mint = rs.mint

    if found is None and script_path:
        found = opnet_key(tx)
    inscriptions = find_inscriptions(tx) if script_path else []
    if found is None and inscriptions:
        found = inscription_key(inscriptions[0])
        if found[0] == "brc20":
            brc20 = brc20_fields(inscription_json(inscriptions[0]))
    if found is None and script_path:
        found = meta_key(find_envelopes(tx))
    if found is None and "p2ms" in out_types:
        found = ("stamps", "stamps:p2ms", "Stamps/Counterparty (bare multisig)")
    if found is None and "op_return" in out_types:
        found = classify_opreturn(tx.vout[out_types.index("op_return")].script, tx)
    if found is None:
        found = _heuristic(tx, out_types)

    category, key, label = found
    recipients = tuple({o.script for o, t in zip(tx.vout, out_types) if t != "op_return"})
    return TxInfo(
        txid=tx.txid,
        category=category,
        key=key,
        label=label,
        vsize=tx.vsize,
        fingerprint=fingerprint(tx, in_types, out_types),
        recipients=recipients,
        inscriptions=len(inscriptions),
        rune_mint=rune_mint,
        pq=pq_found,
        swap_value=tx.vout[0].value if category == "swaps" and tx.vout else 0,
        brc20=brc20,
    )


def _pq_key(scheme: str, role: str) -> tuple[str, str, str]:
    return "post_quantum", f"pq:{scheme}:{role}", pq.label(scheme, role)


def mark_post_quantum(info: TxInfo, scheme: str, role: str) -> None:
    """Переклассифицировать tx, если про замок известно извне (флаг mempool + prevout)."""
    info.category, info.key, info.label = _pq_key(scheme, role)
    info.pq = (scheme, role)
    info.rune_mint = None
    info.swap_value = 0
    info.brc20 = None


def _runes_key(rs: Runestone) -> tuple[str, str, str]:
    if rs.protocol:
        return _alkanes_key(rs.protocol)
    if rs.cenotaph:
        return "runes", "runes:cenotaph", "Runes cenotaph"
    if rs.etching:
        return "runes", "runes:etch", "Runes etching"
    if rs.mint:
        block, tx = rs.mint
        return "runes", f"runes:mint:{block}:{tx}", f"Rune mint {block}:{tx}"
    return "runes", "runes:transfer", "Runes переводы"


def _alkanes_key(protocol: list[int]) -> tuple[str, str, str]:
    stones = decode_protostones(protocol)
    alkanes = [call for ptag, call in stones if ptag == ALKANES_PROTOCOL_TAG]
    calls = [c for c in alkanes if c is not None]
    if calls:
        block, tx, opcode = calls[0]
        name = KNOWN_ALKANES.get((block, tx), "")
        op = ALKANES_OPCODES.get(opcode, f"op{opcode}")
        label = f"Alkanes {name} {op} ({block}:{tx})" if name else f"Alkanes {block}:{tx} {op}"
        return "alkanes", f"alkanes:{block}:{tx}:{opcode}", label
    if alkanes:
        return "alkanes", "alkanes:transfer", "Alkanes переводы/консолидации"
    if stones:
        tag = stones[0][0]
        return "alkanes", f"protorunes:{tag}", f"Protorunes (протокол {tag})"
    return "alkanes", "alkanes:other", "Alkanes/protorunes (не разобрано)"


def _heuristic(tx: Tx, out_types: list[str]) -> tuple[str, str, str]:
    n_in = len(tx.vin)
    spend = [o for o, t in zip(tx.vout, out_types) if t != "op_return"]
    n_out = len(spend)
    if n_in >= 5 and n_out >= 5:
        same = Counter(o.value for o in spend if o.value >= _COINJOIN_MIN_VALUE).most_common(1)
        if same and same[0][1] >= 5:
            return "coinjoin", "coinjoin", "CoinJoin"
    if (n_in >= 5 and n_out == 1) or (n_in >= 10 and n_out <= 2):
        return "consolidation", "consolidation", "Консолидации"
    if n_out >= 10 and n_in <= 5:
        return "batch", "batch", "Батч-выплаты"
    return "payment", "payment", "Обычные платежи"


def _count_bucket(c: int) -> str:
    return str(c) if c <= 3 else ("4-9" if c < 10 else "10+")


def fingerprint(tx: Tx, in_types: list[str], out_types: list[str]) -> str:
    """Форма транзакции. Боты/минтеры шлют тысячи tx с одинаковой формой — по ней ловим
    однородную активность даже у протоколов, которых классификатор не знает."""
    ins = Counter(in_types)
    in_part = "+".join(f"{t}x{_count_bucket(c)}" for t, c in sorted(ins.items()))
    outs = []
    for o, t in list(zip(tx.vout, out_types))[:6]:
        if t == "op_return":
            outs.append("op_return:" + o.script[1:3].hex())
        elif o.value < DUST_EXACT_MAX:
            outs.append(f"{t}:{o.value}")
        else:
            outs.append(t)
    if len(tx.vout) > 6:
        outs.append(f"+{_count_bucket(len(tx.vout) - 6)}")
    rbf = any(i.sequence < 0xFFFFFFFE for i in tx.vin)
    return (
        f"v{tx.version}|{in_part}|{','.join(outs)}"
        f"|{'lt0' if tx.locktime == 0 else 'lt'}|{'rbf' if rbf else 'final'}"
    )
