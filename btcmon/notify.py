"""Доставка алертов: Discord webhook (embeds) или консоль в режиме --dry-run."""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from . import pq
from .analyzer import BlockReport
from .chain import describe_script
from .classify import CATEGORY_LABELS
from .config import Config
from .detector import HIGH, INFO, WARN, Alert, Baseline
from .fmt import Links, bar, btc, link, mult, num, pct, satvb, vmb

log = logging.getLogger(__name__)

COLORS = {HIGH: 0xE74C3C, WARN: 0xF1C40F, INFO: 0x2ECC71}
# цвет полосы — вид события: в ленте видно, что пришло, ещё до чтения
KIND_COLORS = {
    "item": 0xF7931A, "early": 0x2ECC71, "mempool_mint": 0xF1C40F, "progress": 0x3498DB,
    "post_quantum": 0x9B59B6, "mempool_flood": 0x3498DB, "fee_end": 0x2ECC71,
    "block_fee": 0xE74C3C, "fee_spike": 0xE74C3C, "fee_escalate": 0xE74C3C,
}
# канал по виду алерта; вида нет в таблице или канал не задан — webhook_url
CHANNEL_OF_KIND = {
    "early": "degen", "mempool_mint": "degen", "progress": "degen",
    "item": "blocks", "category": "blocks", "pattern": "blocks", "address": "blocks",
    "post_quantum": "blocks", "swapbig": "blocks",
    "block_fee": "fees", "fee_spike": "fees", "fee_escalate": "fees", "fee_end": "fees", "mempool_flood": "fees",
}
FEED_COLOR = 0x95A5A6
_MAX_EMBEDS = 10
_MAX_URL = 2000  # Discord отклоняет всё сообщение, если url у embed длиннее 2048
_MAX_CHARS = 5800  # лимит Discord — 6000 на все embeds сообщения, держим запас
_MD_LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_TS_TAG = re.compile(r"<t:(\d+):[tTdDfFR]>")


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), tz=timezone.utc).isoformat()


def _embed_chars(e: dict) -> int:
    n = len(e.get("title", "")) + len(e.get("description", ""))
    n += len((e.get("footer") or {}).get("text", ""))
    return n + sum(len(f.get("name", "")) + len(f.get("value", "")) for f in e.get("fields", []))


def _to_console(text: str) -> str:
    text = _TS_TAG.sub(lambda m: datetime.fromtimestamp(int(m.group(1))).strftime("%H:%M"), text)
    return _MD_LINK.sub(r"\1 <\2>", text).replace("**", "").replace("`", "")


class Notifier:
    def __init__(self, cfg: Config, links: Links, dry_run: bool = False) -> None:
        self.cfg = cfg
        self.links = links
        self.dry_run = dry_run

    # --- публичное ------------------------------------------------------------------------------

    def channel_url(self, kind: str) -> str:
        channel = CHANNEL_OF_KIND.get(kind)
        return (getattr(self.cfg, f"webhook_{channel}") if channel else "") or self.cfg.webhook_url

    def route(self, alerts: list[Alert]) -> dict[str, list[Alert]]:
        groups: dict[str, list[Alert]] = {}
        for a in alerts:
            groups.setdefault(self.channel_url(a.kind), []).append(a)
        return groups

    def send_alerts(self, alerts: list[Alert]) -> bool:
        ok = True
        for a in alerts:
            log.info("алерт %s | %s", a.key, a.title)  # ключ для [homogeneity] mute: в сообщении он лишний
        for url, group in self.route(alerts).items():
            embeds = _unique_urls([self.alert_embed(a) for a in group])
            # пинг — только в то сообщение, где есть важный алерт, а не во все каналы разом
            content = self.cfg.mention if self.cfg.mention and any(a.level == HIGH for a in group) else ""
            ok = self._deliver(url, embeds, content) and ok
        return ok

    def send_feed(self, report: BlockReport, base: Baseline | None) -> bool:
        if not self.cfg.feed_webhook_url or self.dry_run:
            return True  # лента блоков — только если задан отдельный вебхук
        return self._deliver(self.cfg.feed_webhook_url, [feed_embed(report, base, self.links)], "")

    def send_text(self, title: str, lines: list[str], level: str = INFO) -> bool:
        embed = {"title": title[:256], "description": "\n".join(lines)[:4096], "color": COLORS[level], "timestamp": _iso()}
        return self._deliver(self.cfg.webhook_url, [embed], "")

    @staticmethod
    def alert_embed(a: Alert) -> dict:
        color = KIND_COLORS.get(a.kind, COLORS.get(a.level, FEED_COLOR))
        e = {"title": a.title[:256], "description": "\n".join(a.lines)[:4096], "color": color, "timestamp": _iso()}
        if a.url and len(a.url) <= _MAX_URL:
            e["url"] = a.url
        if a.fields:
            e["fields"] = [{"name": n[:256], "value": v[:1024], "inline": True} for n, v in a.fields]
        return e

    # --- доставка -------------------------------------------------------------------------------

    def _deliver(self, url: str, embeds: list[dict], content: str) -> bool:
        if self.dry_run or not url:
            out = []
            for e in embeds:
                out.append(f"\n[{e.get('footer', {}).get('text', 'алерт')}] {_to_console(e['title'])}")
                out += [f"    {_to_console(line)}" for line in e.get("description", "").splitlines()]
                out += [f"    {f['name']}: " + _to_console(f["value"]).replace("\n", ", ") for f in e.get("fields", [])]
            print("\n".join(out), flush=True)  # flush: при выводе в файл/пайп иначе застрянет в буфере
            return True
        ok = True
        for i, batch in enumerate(self._batches(embeds)):
            payload = {
                "username": self.cfg.username,
                "embeds": batch,
                "allowed_mentions": {"parse": ["roles", "users", "everyone"]},
            }
            if content and i == 0:
                payload["content"] = content
            ok = self._post(url, payload) and ok
        return ok

    @staticmethod
    def _batches(embeds: list[dict]) -> list[list[dict]]:
        batches: list[list[dict]] = []
        batch: list[dict] = []
        size = 0
        for e in embeds:
            n = _embed_chars(e)
            if batch and (len(batch) >= _MAX_EMBEDS or size + n > _MAX_CHARS):
                batches.append(batch)
                batch, size = [], 0
            batch.append(e)
            size += n
        if batch:
            batches.append(batch)
        return batches

    def _post(self, url: str, payload: dict) -> bool:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8", "replace")  # суррогат не роняет пачку
        target = url + ("&" if "?" in url else "?") + "wait=true"
        for attempt in range(1, 6):
            req = urllib.request.Request(
                target,
                data=body,
                method="POST",
                # без своего User-Agent Cloudflare перед Discord отвечает 403 (error 1010)
                headers={"Content-Type": "application/json", "User-Agent": "btc-monik/1.0 (discord webhook)"},
            )
            try:
                with urllib.request.urlopen(req, timeout=20):
                    return True
            except urllib.error.HTTPError as e:
                text = e.read()[:400].decode("utf-8", "replace")
                if e.code == 429:
                    wait = _retry_after(text, e.headers.get("Retry-After"))
                    log.warning("Discord rate limit, жду %.1fs", wait)
                    time.sleep(wait + 0.25)
                    continue
                if e.code >= 500:
                    time.sleep(2 ** attempt)
                    continue
                log.error("Discord отклонил сообщение: HTTP %s %s", e.code, text)
                return False  # 4xx — битый payload или неверный вебхук, повтор не поможет
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                log.warning("Discord недоступен (%s), попытка %d/5", e, attempt)
                time.sleep(2 ** attempt)
        log.error("Discord: сообщение не доставлено после 5 попыток")
        return False


def _unique_urls(embeds: list[dict]) -> list[dict]:
    """Одинаковый url в одном сообщении оставляем первому: иначе Discord схлопнет такие embeds в один."""
    seen: set[str] = set()
    for e in embeds:
        if e.get("url") in seen:
            del e["url"]
        elif "url" in e:
            seen.add(e["url"])
    return embeds


def _retry_after(body: str, header: str | None) -> float:
    try:
        return float(json.loads(body).get("retry_after", 1.0))
    except (ValueError, AttributeError):
        pass
    try:
        return float(header) if header else 1.0
    except ValueError:
        return 1.0


# --- представления блока -----------------------------------------------------------------------

def feed_embed(r: BlockReport, base: Baseline | None, links: Links) -> dict:
    """Короткая сводка по каждому блоку — для отдельного канала-ленты."""
    lines = []
    for cat, b in sorted(r.categories.items(), key=lambda kv: kv[1].vsize, reverse=True)[:6]:
        lines.append(f"`{bar(r.vsize_share(b))}` {pct(r.vsize_share(b))} {CATEGORY_LABELS.get(cat, cat)}")
    top = r.top_items(4, protocol_only=True)
    if top:
        lines.append("**Топ:** " + "; ".join(f"{link(b.label, Links.item(k))} {pct(r.count_share(b))}" for k, b in top))
    if r.post_quantum:
        shown = ", ".join(link(pq.describe(p.scheme, p.role), links.tx(p.txid)) for p in r.post_quantum[:3])
        more = f" и ещё {num(len(r.post_quantum) - 3)}" if len(r.post_quantum) > 3 else ""
        lines.append(f"🛡 **Post-Quantum:** {shown}{more}")
    fee_line = f"Медиана {satvb(r.median_rate)}"
    if base and base.fee and r.median_rate:
        fee_line += f" ({mult(r.median_rate / base.fee)} к фону)"
    lines.append(fee_line + f" · комиссии {btc(r.fees)} · {link('mempool', links.block(r.hash or r.height))}")
    return {
        "title": f"Блок {num(r.height)} · {r.pool} · {num(r.tx_count)} tx",
        "description": "\n".join(lines)[:4096],
        "color": FEED_COLOR,
        "timestamp": _iso(r.timestamp),
    }


def report_text(r: BlockReport) -> str:
    """Подробный отчёт по блоку для консоли (--block)."""
    out = [
        f"\n══ Блок {num(r.height)} · {r.pool} · {num(r.tx_count)} tx · {vmb(r.vsize)} · "
        f"медиана {satvb(r.median_rate)} · комиссии {btc(r.fees)} · inscriptions {num(r.inscriptions)}",
        "Категории:              место    tx  комиссии  медиана",
    ]
    for cat, b in sorted(r.categories.items(), key=lambda kv: kv[1].vsize, reverse=True):
        out.append(
            f"  {bar(r.vsize_share(b))} {CATEGORY_LABELS.get(cat, cat)[:20]:20s} {pct(r.vsize_share(b)):>6} "
            f"{pct(r.count_share(b)):>6} {pct(r.fee_share(b)):>7}  {satvb(b.median_rate)}"
        )
    out.append("Топ активности (по числу tx):")
    for i, (_, b) in enumerate(r.top_items(12), 1):
        out.append(
            f"  {i:2d}. {b.label[:46]:46s} {num(b.count):>6} tx {pct(r.count_share(b)):>6}  "
            f"место {pct(r.vsize_share(b)):>6}  {satvb(b.median_rate)}"
        )
    out.append("Топ форм транзакций:")
    for fp, b in r.top_patterns(5):
        kind = "обычные " if b.generic * 2 >= b.count else "протокол"
        out.append(f"  {num(b.count):>6} tx {pct(r.count_share(b)):>6} [{kind}] {fp}")
    out.append("Топ получателей:")
    for script, cnt in r.recipients[:5]:
        out.append(f"  {num(cnt):>6} tx  {describe_script(script)}")
    if r.post_quantum:
        out.append("Пост-квантовые транзакции:")
        out += [f"  {p.label:46s} {p.txid}" for p in r.post_quantum]
    return "\n".join(out)
