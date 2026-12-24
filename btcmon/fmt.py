"""Форматирование чисел и ссылок для алертов (Discord markdown) и консоли."""

from __future__ import annotations

import re
from urllib.parse import quote

from .pq import FAQ_URL as PQ_FAQ_URL


def num(n: float) -> str:
    return f"{n:,.0f}".replace(",", " ")


def pct(x: float) -> str:
    v = x * 100
    return f"{v:.1f}%" if v < 10 else f"{v:.0f}%"


def satvb(x: float | None) -> str:
    if x is None:
        return "—"
    if x < 10:
        return f"{x:.2f} sat/vB"
    if x < 100:
        return f"{x:.1f} sat/vB"
    return f"{x:.0f} sat/vB"


def btc(sats: int) -> str:
    if sats < 100_000:
        return f"{num(sats)} sat"
    return f"{sats / 1e8:.4f} BTC"


def mult(x: float) -> str:
    return f"×{x:.1f}" if x < 100 else f"×{x:.0f}"


def vmb(vbytes: float) -> str:
    return f"{vbytes / 1e6:.1f} vMB"


def bar(frac: float, width: int = 10) -> str:
    filled = max(0, min(width, round(frac * width)))
    return "█" * filled + "░" * (width - filled)


def duration(seconds: float) -> str:
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} мин"
    return f"{minutes // 60} ч {minutes % 60} мин"


def ts_tag(ts: float) -> str:
    """Время для Discord: каждый увидит его в своём часовом поясе (в консоли — см. notify._to_console)."""
    return f"<t:{int(ts)}:t>"


def short(value: str, keep: int = 6) -> str:
    return value if len(value) <= keep * 2 + 1 else f"{value[:keep]}…{value[-keep:]}"


def plural(n: int, forms: tuple[str, str, str]) -> str:
    n100, n10 = n % 100, n % 10
    form = forms[2] if 11 <= n100 <= 14 else forms[0] if n10 == 1 else forms[1] if 2 <= n10 <= 4 else forms[2]
    return f"{num(n)} {form}"


# подписи классификатора («Rune mint X») живут в журнале и blocks.jsonl, поэтому их не меняем:
# по-русски актив называем только в самом сообщении
_CONTENT_TYPE = re.compile(r"^Inscriptions ([\w.+-]+/([\w.+-]+))")
_CONTENT_NAMES = {"text/plain": "текст", "image/svg+xml": "svg"}
_HUMAN = tuple((re.compile(rx), repl) for rx, repl in (
    (r"^Rune mint (.+)$", r"Минт руны \1"),
    (r"^Runes etching$", "Выпуск новых рун"),
    (r"^Runes переводы$", "Переводы рун"),
    (r"^BRC-20 mint (.+)$", r"Минт BRC-20 \1"),
    (r"^BRC-20 transfer (.+)$", r"Переводы BRC-20 \1"),
    (r"^BRC-20 deploy (.+)$", r"Деплой BRC-20 \1"),
    (r"^Alkanes (.+) mint \(\d+:\d+\)$", r"Минт Alkanes \1"),
    (r"^Alkanes (\d+:\d+) mint$", r"Минт Alkanes \1"),
))


def human(label: str) -> str:
    """Имя актива для сообщения: «Rune mint X» → «Минт руны X»; незнакомая подпись — как есть."""
    if m := _CONTENT_TYPE.match(label):
        return "Ординалы " + _CONTENT_NAMES.get(m[1], m[2])
    for rx, repl in _HUMAN:
        if rx.match(label):
            return rx.sub(repl, label)
    return label


class Links:
    def __init__(self, explorer: str) -> None:
        self.explorer = explorer.rstrip("/")

    def tx(self, txid: str) -> str:
        return f"{self.explorer}/tx/{txid}"

    def block(self, ref: int | str) -> str:
        return f"{self.explorer}/block/{ref}"

    def address(self, addr: str) -> str:
        return f"{self.explorer}/address/{addr}"

    @staticmethod
    def item(key: str) -> str | None:
        """Ссылка на сам актив (руна, коллекция), если она осмысленна."""
        parts = key.split(":")
        if key.startswith("runes:mint:") and len(parts) == 4:
            return f"https://ordinals.com/rune/{parts[2]}:{parts[3]}"
        # шаблоны Ordiscan проверены запросами: /brc20/<тикер> ведёт на inscription деплоя,
        # /alkane/<block:tx> — на страницу токена/контракта (и для 4:n)
        if key.startswith(("brc-20:mint:", "brc-20:deploy:")) and len(parts) == 3 and parts[2]:
            return f"https://ordiscan.com/brc20/{quote(parts[2], safe='', errors='replace')}"
        if parts[0] == "alkanes" and len(parts) == 4 and parts[1].isdigit() and parts[2].isdigit():
            return f"https://ordiscan.com/alkane/{parts[1]}:{parts[2]}"
        if key.startswith(("ins:parent:", "ins:delegate:")):
            return f"https://ordinals.com/inscription/{parts[2]}"
        if key.startswith("pq:"):
            return PQ_FAQ_URL
        return None


def link(text: str, url: str | None) -> str:
    return f"[{text}]({url})" if url else text
