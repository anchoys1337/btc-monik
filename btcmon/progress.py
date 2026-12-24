"""Прогресс минта: сколько уже заминчено и когда кончится — строка в алертах и вехи 50% / 90% / закрыт.

Руны: условия (кап, сумма, окно по высоте) — из etching-транзакции (RuneResolver, кэш вечный),
сколько раз заминчено — индексатор ord на ordinals.com (раз на блок на руну).
BRC-20: публичного API без ключа нет — считаем сами, но только токены, деплой которых монитор видел:
сумма amt действительных минтов с блока деплоя. Деплой до запуска монитора — прогресса нет.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from .api import ApiError
from .fmt import bar, num, pct, plural
from .protocols import U64_MAX

if TYPE_CHECKING:
    from .analyzer import BlockReport, RuneResolver
    from .state import State

log = logging.getLogger(__name__)

BLOCK_MINUTES = 10  # для ETA
RUNE_MINT_PREFIX = "runes:mint:"
BRC20_MINT_PREFIX = "brc-20:mint:"
_BRC20_BOOK_LIMIT = 1000  # токенов в книге; вытесняются давно не минтившиеся
_STATUS_CACHE_LIMIT = 200


class RuneStatusAPI(Protocol):
    def rune_status(self, rune_id: str) -> dict: ...


@dataclass(slots=True)
class Progress:
    done: float  # руны — сколько раз заминчено; BRC-20 — сколько токенов
    total: float | None  # кап в тех же единицах; None — без предела (UNCOMMON•GOODS)
    per_mint: float = 1.0  # единиц за один минт (BRC-20 — lim): темп приходит в tx за блок
    closed: bool = False
    start: int | None = None  # окно минта по высоте: [start, end)
    end: int | None = None
    since: int | None = None  # BRC-20: блок деплоя

    @property
    def frac(self) -> float | None:
        return min(1.0, self.done / self.total) if self.total else None


def eta(blocks: float) -> str:
    minutes = blocks * BLOCK_MINUTES
    if minutes < 60:
        return f"~{max(1, round(minutes))} мин"
    hours = minutes / 60
    return f"~{round(hours)} ч" if hours < 48 else f"~{round(hours / 24)} сут"


def progress_line(p: Progress, pace: float | None, height: int | None, mempool_n: int = 0) -> str:
    """Строка для алерта. pace — минтов (tx) за блок, height — последний разобранный блок."""
    if p.closed:
        if p.total and p.done >= p.total:
            return "Минт закрыт: всё заминчено"
        return f"Минт закрыт: окно кончилось на блоке {num(p.end or 0)}"
    if height is not None and p.start is not None and height + 1 < p.start:
        left = p.start - height - 1
        return f"Минт откроется с блока {num(p.start)} (через {num(left)} бл., {eta(left)})"
    parts, to_cap = [], None
    if p.frac is not None and p.total is not None:
        left = math.ceil((p.total - p.done) / p.per_mint)
        rest = f"осталось {plural(left, ('минт', 'минта', 'минтов'))}"
        if pace:
            to_cap = math.ceil(left / pace)
            rest += f", ~{num(to_cap)} бл. ({eta(to_cap)})"
        parts += [f"Заминчено {pct(p.frac)} {bar(p.frac)}", rest]
    else:
        parts.append(f"Минтов: {num(p.done)}")
    if mempool_n:
        parts.append(f"+{num(mempool_n)} в мемпуле")
    if p.end is not None and height is not None:
        window = max(0, p.end - height - 1)
        if to_cap is None or window < to_cap:  # окно важно, только если закроется раньше, чем выберут кап
            parts.append(f"минт до блока {num(p.end)} ({eta(window)})")
    return " · ".join(parts)


def _rune_id(key: str) -> tuple[int, int] | None:
    parts = key.split(":")
    if len(parts) != 4 or not key.startswith(RUNE_MINT_PREFIX):
        return None
    try:
        return int(parts[2]), int(parts[3])
    except ValueError:
        return None


def _window(info: dict) -> tuple[int | None, int | None]:
    """Окно минта как в ord: начало — позднее из абсолютного и относительного, конец — раннее."""
    block = info.get("block") or 0
    starts = [h for h in (info.get("hs"), None if info.get("os") is None else block + info["os"]) if h is not None]
    ends = [h for h in (info.get("he"), None if info.get("oe") is None else block + info["oe"]) if h is not None]
    return (max(starts) if starts else None), (min(ends) if ends else None)


class RuneProgress:
    def __init__(self, resolver: RuneResolver, api: RuneStatusAPI) -> None:
        self.resolver = resolver
        self.api = api
        self._cache: dict[str, tuple[int, dict]] = {}  # rune id → (высота, статус): раз на блок
        self._down: int | None = None  # высота, на которой ordinals.com не ответил

    def status(self, key: str, height: int) -> Progress | None:
        rid = _rune_id(key)
        if rid is None:
            return None
        info = self.resolver.info(*rid)
        if not info or not info.get("terms") or not info.get("cap"):
            return None  # без условий минта (только премайн) — минтить нечего
        st = self._fetch(f"{rid[0]}:{rid[1]}", height)
        if st is None:
            return None
        cap, mints = info["cap"], st["mints"]
        total = cap if cap <= U64_MAX else None  # кап u128 max — «без предела»
        start, end = _window(info)
        closed = (total is not None and mints >= total) or (end is not None and height + 1 >= end)
        return Progress(mints, total, 1.0, closed, start, end)

    def line(self, key: str, pace: float | None, height: int, mempool_n: int = 0) -> str | None:
        p = self.status(key, height)
        return None if p is None else progress_line(p, pace, height, mempool_n)

    def _fetch(self, rune_id: str, height: int) -> dict | None:
        hit = self._cache.get(rune_id)
        if hit is not None and hit[0] == height:
            return hit[1]
        if self._down == height:
            return None  # ordinals.com уже подвёл на этом блоке — не тормозим цикл повторами
        try:
            st = self.api.rune_status(rune_id)
        except ApiError as e:
            log.warning("прогресс минта %s: ordinals.com не ответил (%s) — до следующего блока без прогресса",
                        rune_id, e)
            self._down = height
            return None
        if len(self._cache) >= _STATUS_CACHE_LIMIT:
            self._cache.clear()
        self._cache[rune_id] = (height, st)
        return st


class Brc20Book:
    """BRC-20 деплои, которые монитор видел сам, и сумма их минтов; живёт в state.brc20_deploys."""

    def __init__(self, state: State) -> None:
        self.book: dict[str, dict] = state.brc20_deploys

    def on_block(self, r: BlockReport) -> None:
        # тикеры, для которых этот блок уже учтён: повтор блока (реорг на вершине) не удваивает сумму
        stale = {t for t, rec in self.book.items() if rec["last"] >= r.height}
        for op in r.brc20:
            tick, kind = op.get("tick"), op.get("op")
            if not tick or tick in stale:
                continue
            rec = self.book.get(tick)
            if kind == "deploy":
                if rec is None and op.get("max"):  # первый деплой побеждает, повторные недействительны
                    self.book[tick] = {"h": r.height, "max": op["max"], "lim": op.get("lim") or op["max"],
                                       "minted": 0.0, "last": r.height}
            elif kind == "mint" and rec is not None:
                amt = op.get("amt")
                if amt and amt <= rec["lim"]:  # amt больше lim — минт недействителен
                    rec["minted"] = min(rec["max"], rec["minted"] + amt)
                rec["last"] = r.height
        if len(self.book) > _BRC20_BOOK_LIMIT:
            for t in sorted(self.book, key=lambda t: self.book[t]["last"])[: len(self.book) - _BRC20_BOOK_LIMIT]:
                del self.book[t]

    def status(self, tick: str) -> Progress | None:
        rec = self.book.get(tick.lower())
        if rec is None:
            return None
        return Progress(rec["minted"], rec["max"], rec["lim"], rec["minted"] >= rec["max"], since=rec["h"])

    def line(self, tick: str, pace: float | None) -> str | None:
        p = self.status(tick)
        return None if p is None else progress_line(p, pace, None)


class MintProgress:
    """Прогресс по ключу актива: руны — ordinals.com, BRC-20 — своя книга. None — для ключа прогресса нет."""

    def __init__(self, runes: RuneProgress | None, brc20: Brc20Book | None) -> None:
        self.runes = runes
        self.brc20 = brc20

    def status(self, key: str, height: int) -> Progress | None:
        if key.startswith(RUNE_MINT_PREFIX) and self.runes is not None:
            return self.runes.status(key, height)
        if key.startswith(BRC20_MINT_PREFIX) and self.brc20 is not None:
            return self.brc20.status(key[len(BRC20_MINT_PREFIX):])
        return None

    def line(self, key: str, pace: float | None, height: int, mempool_n: int = 0) -> str | None:
        p = self.status(key, height)
        return None if p is None else progress_line(p, pace, height, mempool_n)
