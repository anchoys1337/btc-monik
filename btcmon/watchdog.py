"""Служебное: сторож (блоков нет / API лежит) и дайджест раз в несколько часов — он же heartbeat."""

from __future__ import annotations

import time
from dataclasses import dataclass

from .analyzer import BlockReport
from .config import Config
from .detector import INFO, WARN, Alert
from .fmt import duration, link, Links, num, plural, satvb
from .state import State

_TAG_CATEGORIES = frozenset({"meta", "opnet"})  # «метки протоколов»: теги envelope и контракты OP_NET
_SEEN_TAGS_LIMIT = 2000
_ITEMS_PER_BLOCK = 30  # сколько активов блока копить: хвост мелочи в дайджест всё равно не попадёт
_ITEMS_LIMIT = 500
_NEW_MIN_TXS = 50  # «новый актив периода» — от стольких tx за период
_TOP = 5
_NEW_LIST = 8
_TAGS_LIST = 15
KIND_NAMES = {
    "item": "однородная активность", "early": "ранние сигналы", "category": "категории", "pattern": "шаблоны",
    "address": "адреса-магниты", "block_fee": "дорогие блоки", "post_quantum": "PQ", "swapbig": "крупные свопы",
    "fee_spike": "скачки комиссий", "fee_escalate": "рост комиссий", "fee_end": "нормализация комиссий",
    "mempool_flood": "флуд мемпула", "mempool_mint": "минты в мемпуле", "progress": "прогресс минтов",
}


@dataclass
class Notice:
    title: str
    lines: list[str]
    level: str = INFO


class Watchdog:
    """Один алерт на инцидент и сообщение о восстановлении. Время — секунды (time.time())."""

    def __init__(self, cfg: Config, now: float) -> None:
        self.cfg = cfg
        self.last_block = now  # время последнего нового блока (до первого — время старта)
        self.height: int | None = None
        self.fail_since: float | None = None
        self.quiet_from: float | None = None  # с какого момента тишина, о которой уже сказали
        self.api_alerted = False

    def block_seen(self, now: float, height: int) -> None:
        self.last_block, self.height = now, height

    def api_ok(self, now: float) -> None:
        self.fail_since = None

    def api_fail(self, now: float) -> None:
        if self.fail_since is None:
            self.fail_since = now

    def check(self, now: float) -> list[Notice]:
        out: list[Notice] = []
        quiet = now - self.last_block
        if quiet >= self.cfg.watchdog_no_block_min * 60:
            if self.quiet_from is None:
                self.quiet_from = self.last_block
                last = f"Последний обработанный блок: {num(self.height)}" if self.height else "С запуска блоков не было"
                out.append(Notice(f"⚠️ Нет новых блоков {duration(quiet)}", [
                    last, "Блоки иногда идут дольше часа; если тишина затянулась — проверь API и сеть сервера",
                ], WARN))
        elif self.quiet_from is not None:
            pause = now - self.quiet_from
            self.quiet_from = None
            out.append(Notice("✅ Блоки снова идут", [f"Новый блок {num(self.height or 0)} — пауза {duration(pause)}"]))
        if self.fail_since is not None and now - self.fail_since >= self.cfg.watchdog_api_fail_min * 60:
            if not self.api_alerted:
                self.api_alerted = True
                out.append(Notice(f"⚠️ API не отвечает {duration(now - self.fail_since)}", [
                    "Запросы к mempool.space/blockstream падают подряд; монитор продолжает попытки",
                ], WARN))
        elif self.api_alerted and self.fail_since is None:
            self.api_alerted = False
            out.append(Notice("✅ API снова отвечает", ["Запросы проходят, монитор работает"]))
        return out


class Digest:
    """Сводка за период: блоки, алерты по видам, комиссии, топ и новые активы, новые метки протоколов.
    Накопитель живёт в state.digest — переживает рестарт."""

    def __init__(self, cfg: Config, state: State) -> None:
        self.cfg = cfg
        self.state = state

    def start(self, now: float, base_keys: set[str]) -> None:
        if not self.state.digest:
            self._reset(now, base_keys)

    def _reset(self, now: float, base_keys: set[str]) -> None:
        # фон на старте периода: «новый актив» — тот, которого в нём не было
        self.state.digest = {"start": now, "blocks": 0, "h0": None, "h1": None, "fee_min": None, "fee_max": None,
                             "alerts": {}, "items": {}, "base": sorted(base_keys), "tags": []}

    def on_block(self, r: BlockReport) -> None:
        if not self.state.digest:
            self._reset(time.time(), set())
        d = self.state.digest
        d["blocks"] += 1
        d["h0"] = r.height if d["h0"] is None else min(d["h0"], r.height)
        d["h1"] = r.height if d["h1"] is None else max(d["h1"], r.height)
        if r.median_rate is not None:
            d["fee_min"] = r.median_rate if d["fee_min"] is None else min(d["fee_min"], r.median_rate)
            d["fee_max"] = r.median_rate if d["fee_max"] is None else max(d["fee_max"], r.median_rate)
        items = d["items"]
        for key, b in r.top_items(_ITEMS_PER_BLOCK, protocol_only=True):
            row = items.setdefault(key, [b.label, 0])
            row[0] = b.label  # имя руны могло разрешиться позже первого появления
            row[1] += b.count
        if len(items) > _ITEMS_LIMIT:
            for key, _ in sorted(items.items(), key=lambda kv: kv[1][1])[:len(items) - _ITEMS_LIMIT]:
                del items[key]
        seen = self.state.seen_tags
        for key, b in r.items.items():
            if b.category in _TAG_CATEGORIES and key not in seen:
                seen.append(key)
                d["tags"].append(key)
        del seen[:-_SEEN_TAGS_LIMIT]

    def on_alerts(self, alerts: list[Alert]) -> None:
        if not alerts:
            return
        if not self.state.digest:
            self._reset(time.time(), set())
        acc = self.state.digest["alerts"]
        for a in alerts:
            acc[a.kind] = acc.get(a.kind, 0) + 1

    def due(self, now: float) -> bool:
        hours = self.cfg.digest_hours
        return hours > 0 and bool(self.state.digest) and now - self.state.digest["start"] >= hours * 3600

    def flush(self, now: float, base_keys: set[str]) -> Notice:
        d = self.state.digest or {"start": now, "blocks": 0, "alerts": {}, "items": {}, "base": [], "tags": []}
        n_alerts = sum(d["alerts"].values())
        hours = max(1, round((now - d["start"]) / 3600))
        title = (f"🗒 Дайджест за {hours} ч: {plural(d['blocks'], ('блок', 'блока', 'блоков'))}, "
                 f"{plural(n_alerts, ('алерт', 'алерта', 'алертов'))}")
        lines = []
        if d["blocks"]:
            lines.append(f"Блоки {num(d['h0'])}–{num(d['h1'])} · медиана комиссий "
                         f"{satvb(d['fee_min'])} – {satvb(d['fee_max'])}")
        else:
            lines.append("Новых блоков за период не было")
        if d["alerts"]:
            lines.append("Алерты: " + ", ".join(
                f"{KIND_NAMES.get(k, k)} ×{n}" for k, n in sorted(d["alerts"].items(), key=lambda kv: -kv[1])))
        ranked = sorted(d["items"].items(), key=lambda kv: kv[1][1], reverse=True)
        if ranked:
            lines.append("Топ активов: " + "; ".join(
                f"{link(label, Links.item(k))} — {num(tx)} tx" for k, (label, tx) in ranked[:_TOP]))
        base = set(d.get("base", []))
        new = [(k, label, tx) for k, (label, tx) in ranked if tx >= _NEW_MIN_TXS and k not in base][:_NEW_LIST]
        if new:
            lines.append("Новые активы: " + "; ".join(f"{link(label, Links.item(k))} — {num(tx)} tx" for k, label, tx in new))
        if d["tags"]:
            tags = d["tags"][:_TAGS_LIST]
            more = f" и ещё {num(len(d['tags']) - len(tags))}" if len(d["tags"]) > len(tags) else ""
            lines.append("Новые метки протоколов: " + ", ".join(f"`{t}`" for t in tags) + more)
        self._reset(now, base_keys)
        return Notice(title, lines)
