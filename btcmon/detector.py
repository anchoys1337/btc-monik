"""Правила алертов: однородная активность в блоках, скачки комиссий, резкий рост мемпула.

Логика порогов везде одна: абсолютный порог (доля/сумма) И превышение фона (среднее по
последним baseline_blocks блокам). Абсолютный режет шум, фоновый — постоянный трафик,
который никому не интересен.

Повторы режутся волнами: одна волна активности — один алерт. Волна живёт, пока активность
заметна (проходит абсолютный порог) хотя бы раз в cooldown_blocks блоков; внутри волны
новый алерт только если значение выросло в escalate_factor раз с прошлого алерта. Иначе
прерывистый фон (минт, который заходит в каждый третий блок) алертил бы весь день.
"""

from __future__ import annotations

import logging
import statistics
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable

from . import pq
from .analyzer import BlockReport, Bucket, PostQuantumTx, SwapTx
from .api import MempoolAPI
from .chain import describe_script
from .classify import CATEGORY_LABELS, GENERIC_CATEGORIES
from .config import Config
from .fmt import Links, btc, duration, human, link, mult, num, pct, plural, satvb, short, ts_tag, vmb
from .progress import progress_line
from .state import State

if TYPE_CHECKING:
    from .progress import MintProgress, Progress
    from .stream import KeyStats, MempoolWindow

log = logging.getLogger(__name__)

HIGH, WARN, INFO = "high", "warn", "info"
_HISTORY_TOP = 25  # сколько ключей/шаблонов на блок храним для фона
_HISTORY_MIN_SHARE = 0.002
_PQ_MAX_ACTORS = 3  # отдельных PQ-алертов участников на блок; остальные — одной сводкой, а не шквалом
_PQ_BATCH_LIST = 10  # сколько участников перечислять в сводке
_EARLY_MAX = 5  # ранних алертов на блок: при массовом всплеске — самые сильные, остальные ждут следующего блока
_SWAP_MAX = 3  # крупных свопов на блок
_NO_EARLY = frozenset({"swaps", "post_quantum"})  # свопы судит правило 8, PQ — правило 6
# агрегаты, а не активы: сумма переводов разных токенов растёт после минта, ранним сигналом это не бывает
_STREAM_ESCALATE = 3.0  # минт в мемпуле: повтор внутри волны — при росте tx в окне втрое
_AGGREGATE_KEYS = frozenset({"runes:transfer", "runes:cenotaph", "alkanes:transfer", "alkanes:other", "opret:empty"})
# битмапы давно разобраны: волна надписей «N.bitmap» — дубли занятых номеров или перепродажи, а не минт
# (2026-12-11 пришёл ложный «Минт в мемпуле: Bitmap»); ни ранним сигналом, ни минтом в мемпуле их не считаем
_SKIP_KEYS = _AGGREGATE_KEYS | {"ins:bitmap"}
_MINT_PREFIXES = ("runes:mint:", "brc-20:mint:")  # ключи, у которых бывает прогресс минта
_CLOSED = 100  # веха «минт закрыт» (кап выбран или окно кончилось)


def _blocks_ago(n: int) -> str:
    if n % 10 == 1 and n % 100 != 11:
        word = "блок"
    elif 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        word = "блока"
    else:
        word = "блоков"
    return f"{num(n)} {word} назад"


@dataclass
class Alert:
    kind: str
    key: str
    level: str
    title: str
    lines: list[str]
    value: float = 0.0
    height: int | None = None
    url: str | None = None  # страница актива — ссылка на заголовке
    fields: list[tuple[str, str]] = field(default_factory=list)  # колонки: (название, значение)

    def text(self) -> str:
        return "\n".join([*self.lines, *(f"{name}: {value}" for name, value in self.fields)])


@dataclass
class Baseline:
    blocks: int
    cat: dict[str, float]  # доля места (vsize)
    catn: dict[str, float]  # доля tx
    item: dict[str, float]
    fp: dict[str, float]
    fee: float | None


@dataclass
class MempoolSnapshot:
    ts: float
    count: int
    vsize: float
    next_median: float | None
    next_range: list[float]
    fastest: float | None

    @property
    def current_fee(self) -> float | None:
        return self.next_median if self.next_median is not None else self.fastest


def fetch_snapshot(api: MempoolAPI) -> MempoolSnapshot:
    info = api.mempool()
    projected = api.mempool_blocks()
    fees = api.recommended_fees()
    nxt = projected[0] if projected else {}
    return MempoolSnapshot(
        ts=time.time(),
        count=int(info.get("count", 0)),
        vsize=float(info.get("vsize", 0)),
        next_median=nxt.get("medianFee"),
        next_range=list(nxt.get("feeRange") or []),
        fastest=fees.get("fastestFee"),
    )


# переплата меряется не ниже рыночного минимума: сеть пропускает tx от 0.1 sat/vB, и блок бывает забит
# суб-сатошными минтами (медиана 0.14) — обычный 1 sat/vB кошелька выглядел «переплатой ×7» (замер: 979141)
_FEE_FLOOR = 1.0


def fee_premium(rate: float | None, median: float | None) -> float | None:
    """Медиана ставки актива к медиане вокруг (блок или окно мемпула), но не ниже _FEE_FLOOR."""
    return rate / max(median, _FEE_FLOOR) if rate and median else None


@dataclass(slots=True)
class EarlyScore:
    points: int
    new: bool
    reasons: list[str]


def early_score(
    cfg: Config, min_txs: int, count: int, share: float, base: float, prev: float | None,
    wallets: int, top_share: float, fee_x: float | None,
) -> EarlyScore | None:
    """Баллы раннего сигнала (правило 7 и минт в мемпуле). None — актив мал, не новый и не растущий.

    prev — доля в прошлом блоке (None или 0 — сравнивать не с чем: новизну уже учёл вход, второй балл за неё
    дал бы порог любому новому активу, даже боту); fee_x — медиана ставки актива к медиане вокруг.
    """
    if count < max(1, min_txs):
        return None
    new = base < cfg.early_new_share
    if not new and not (base < cfg.early_rise_max_base and share >= cfg.early_rise_mult * base):
        return None
    points = 2  # размер и новизна/рост — вход их уже доказал
    reasons = ["новая активность" if new else f"рост {mult(share / base)} к обычному"]
    if count >= 4 * min_txs:
        points += 1
        reasons.append(f"крупный: {num(count)} tx")
    if prev and share >= 2 * prev:
        points += 1
        reasons.append(f"{mult(share / prev)} к прошлому блоку")
    per_tx = wallets / count
    if wallets >= 20 and per_tx >= 0.5:
        points += 2 if wallets >= 100 else 1
        reasons.append(f"толпа: {num(wallets)} кошельков")
    if fee_x is not None and fee_x >= 1.5:
        points += 2 if fee_x >= 3 else 1
        reasons.append(f"переплата {mult(fee_x)}")
    if top_share >= 0.8 or per_tx < 0.1:
        points -= 1
        reasons.append("похоже на одного бота")
    return EarlyScore(points, new, reasons)


def history_entry(r: BlockReport) -> dict:
    def shares(rows: list[tuple[str, Bucket]]) -> dict[str, float]:
        return {k: round(s, 4) for k, b in rows if (s := r.count_share(b)) >= _HISTORY_MIN_SHARE}

    return {
        "h": r.height,
        "t": r.timestamp,
        "fee": r.median_rate,
        "avg": round(r.fees / r.vsize, 2) if r.has_fees and r.vsize else None,  # средняя ставка — для скачка комиссий
        "cat": {c: round(r.vsize_share(b), 4) for c, b in r.categories.items()},
        "catn": {c: round(r.count_share(b), 4) for c, b in r.categories.items()},
        "item": shares(r.top_items(_HISTORY_TOP)),
        "fp": shares(r.top_patterns(_HISTORY_TOP)),
    }


@dataclass(slots=True)
class _PqGroup:
    key: str
    scheme: str
    role: str
    addr: str | None  # None — страховка: tx на разные адреса
    txs: list[PostQuantumTx]
    streak: int | None
    total: int
    repeats: int = 0  # сколько раз раньше на этот адрес уже шли массовые PQ
    last_h: int | None = None  # блок прошлого раза


def _main_scheme(txs: list[PostQuantumTx]) -> str:
    """Самая частая опознанная схема группы; unknown — только если других нет."""
    known = Counter(p.scheme for p in txs if p.scheme != "unknown")
    return known.most_common(1)[0][0] if known else "unknown"


class Detector:
    def __init__(self, cfg: Config, state: State, links: Links) -> None:
        self.cfg = cfg
        self.state = state
        self.links = links
        self.stream: MempoolWindow | None = None  # окно потока мемпула, если поток включён
        self.progress: MintProgress | None = None  # прогресс минта рун и BRC-20, если включён

    # --- фон ----------------------------------------------------------------------------------

    def baseline(self) -> Baseline:
        window = self.state.history[-self.cfg.baseline_blocks:]
        n = len(window)

        def mean(name: str) -> dict[str, float]:
            acc: Counter = Counter()
            for entry in window:
                acc.update(entry.get(name, {}))
            return {k: v / n for k, v in acc.items()} if n else {}

        fees = [e["fee"] for e in window if e.get("fee") is not None]
        return Baseline(
            n, mean("cat"), mean("catn"), mean("item"), mean("fp"), statistics.median(fees) if fees else None
        )

    def record(self, r: BlockReport) -> None:
        self.state.history.append(history_entry(r))

    # --- блок ---------------------------------------------------------------------------------

    def on_block(self, r: BlockReport) -> list[Alert]:
        if r.tx_count == 0:
            return []
        cfg = self.cfg
        base = self.baseline()
        alerts: list[Alert] = []
        # активы, заметные в блоке (прошли абсолютный порог), — с алертом или без: эту активность
        # судит правило 1 по её собственному фону, категория и адрес не должны алертить её же в обход
        covered_vsize: Counter = Counter()
        present_items: list[Bucket] = []
        present_keys: set[str] = set()

        # 1. однородная активность: один конкретный актив/протокол занимает заметную долю tx
        for key, b in r.top_items(20, protocol_only=True):
            share = r.count_share(b)
            if share < cfg.item_share or b.count < cfg.item_min_txs:
                continue
            covered_vsize[b.category] += b.vsize
            present_items.append(b)
            present_keys.add(key)
            if key.startswith("pq:"):
                continue  # PQ-активность судит пункт 6 — по участникам, а не по доле tx блока
            bl = base.item.get(key, 0.0)
            ok, streak = self._wave(f"item:{key}", share, r.height, fire=share >= cfg.item_baseline_mult * bl)
            if ok:
                alerts.append(self._item_alert(r, key, b, share, bl, base, streak))

        # 2. категория забивает блок: по месту (крупные tx) или по числу tx (мелкие, как BRC-20 минты),
        #    даже если внутри много разных активов и ни один не прошёл порог пункта 1
        for cat, b in r.categories.items():
            threshold = cfg.category_share.get(cat)
            if threshold is None or covered_vsize[cat] >= 0.5 * b.vsize:
                continue  # место категории в основном занято активами из пункта 1
            by_space = (r.vsize_share(b), base.cat.get(cat, 0.0), "места")
            by_count = (r.count_share(b), base.catn.get(cat, 0.0), "tx")
            present = [h for h in (by_space, by_count) if h[0] >= threshold]
            if not present:
                continue
            hits = [h for h in present if h[0] >= cfg.category_baseline_mult * h[1]]
            share, bl, unit = max(hits or present)
            ok, streak = self._wave(f"cat:{cat}", share, r.height, fire=bool(hits))
            if ok:
                alerts.append(self._category_alert(r, cat, b, share, bl, unit, base, streak))

        # 3. однородность среди "обычных" tx: незнакомый протокол/бот с одинаковой формой транзакций
        for fp, b in r.top_patterns(10):
            if b.generic * 2 < b.count:
                continue  # шаблон объяснён известным протоколом — это пункт 1
            share = r.count_share(b)
            if share < cfg.pattern_share or b.count < cfg.pattern_min_txs:
                continue
            bl = base.fp.get(fp, 0.0)
            ok, streak = self._wave(f"fp:{fp}", share, r.height, fire=share >= cfg.pattern_baseline_mult * bl)
            if ok:
                alerts.append(self._pattern_alert(r, fp, b, share, bl, base, streak))

        # 4. один адрес получает выходы из огромной доли tx (комиссия минт-платформы, раздача, спам)
        for script, cnt in r.recipients[:3]:
            share = cnt / r.tx_count
            if share < cfg.address_share or cnt < cfg.address_min_txs:
                continue
            if sum(ib.recipients.get(script, 0) for ib in present_items) >= 0.5 * cnt:
                continue  # получатель активности из пункта 1 — отдельный алерт был бы дублем
            addr = describe_script(script)
            ok, streak = self._wave(f"addr:{addr}", share, r.height, fire=True)
            if ok:
                alerts.append(self._address_alert(r, addr, cnt, share, streak))

        # 5. блок дорогой относительно фона — и кто за это заплатил. Волна здесь — серия дорогих блоков:
        #    продлевают её только дорогие блоки, иначе вечерний скачок потерялся бы в утренней волне
        if r.median_rate is not None and base.fee:
            ratio = r.median_rate / base.fee
            if r.median_rate >= cfg.spike_min and ratio >= cfg.block_fee_mult:
                ok, streak = self._wave("block_fee", r.median_rate, r.height, fire=True, escalate=cfg.spike_escalate)
                if ok:
                    alerts.append(self._block_fee_alert(r, base, ratio, streak))

        # 6. пост-квантовые транзакции (PQB, QSB, PQSB…): одиночные — эксперименты, алерт только на массовую
        #    активность — много PQ-транз на один адрес или одной схемы на много адресов
        alerts += self._pq_alerts(r)

        # 7. ранний сигнал: новый или растущий актив, пока он мал для пункта 1. Активы, прошедшие порог
        #    пункта 1, — его дело (там свой фон и своя волна), иначе один минт алертил бы дважды
        alerts += self._early_alerts(r, base, present_keys)

        # 8. крупный своп/выплата THORChain, Maya, LI.FI — киты двигаются
        alerts += self._swap_alerts(r)

        # 9. вехи минта (50% / 90% / закрыт) у активов, о которых уже был алерт: волна жива, минт идёт
        alerted = {a.key.split(":", 1)[1] for a in alerts if a.kind in ("item", "early")}
        alerts += self._progress_alerts(r, alerted)
        return [a for a in alerts if not self._muted(a.key)]

    def _early_alerts(self, r: BlockReport, base: Baseline, skip: set[str]) -> list[Alert]:
        cfg = self.cfg
        last = self.state.history[-1] if self.state.history else None
        prev = last.get("item", {}) if last is not None and last.get("h") == r.height - 1 else None
        cands = []
        for key, b in r.top_items(40, protocol_only=True):
            if b.count < cfg.early_min_txs:
                break  # top_items отсортирован по числу tx
            # живая волна правила 1 из прошлых блоков — о минте уже сказано: «растущий» на спаде был бы дублем
            if (key in skip or b.category in _NO_EARLY or key in _SKIP_KEYS
                    or self._wave_alive(f"item:{key}", r.height)):
                continue
            share = r.count_share(b)
            bl = base.item.get(key, 0.0)
            fee_x = self._fee_x(r, b)
            sc = early_score(cfg, cfg.early_min_txs, b.count, share, bl,
                             None if prev is None else prev.get(key, 0.0), b.wallets, b.top_share, fee_x)
            if sc is not None:
                cands.append((sc, key, b, share, fee_x))
        cands.sort(key=lambda c: (c[0].points, c[2].count), reverse=True)
        out: list[Alert] = []
        for sc, key, b, share, fee_x in cands:
            if self._muted(f"early:{key}"):
                continue  # заглушённые не занимают места среди _EARLY_MAX
            # сверх потолка блока волну только продлеваем: новая откроется следующим блоком, если актив жив
            fire = sc.points >= cfg.early_min_score and len(out) < _EARLY_MAX
            ok, streak = self._wave(f"early:{key}", b.count, r.height, fire=fire, escalate=cfg.early_escalate)
            if ok:
                out.append(self._early_alert(r, key, b, share, sc, streak))
        return out

    def _progress_alerts(self, r: BlockReport, alerted: set[str]) -> list[Alert]:
        if self.progress is None:
            return []
        out: list[Alert] = []
        for key, b in r.items.items():
            if not key.startswith(_MINT_PREFIXES):
                continue
            if key not in alerted and not self._block_alerted(key, r.height):
                continue  # о минте не было алерта — и вехи его не нужны (и ordinals.com не дёргаем)
            p = self._safe_progress(key, r.height)
            if p is None:
                continue
            frac = p.frac or 0.0
            mark = _CLOSED if p.closed else 90 if frac >= 0.9 else 50 if frac >= 0.5 else 0
            rec = self.state.cooldowns.setdefault(f"progress:{key}", {"h": r.height, "t": 0.0, "v": 0})
            rec["h"], rec["t"] = r.height, time.time()
            if mark <= rec["v"]:
                continue
            rec["v"] = mark  # пройденные вехи — один раз; при скачке сразу к 90% вехи 50% уже не будет
            if key not in alerted:  # иначе алерт этого блока уже несёт строку прогресса
                out.append(self._progress_alert(r, key, b, p, mark))
        return out

    def _wave_alive(self, key: str, height: int) -> bool:
        wave = self.state.cooldowns.get(key)
        return wave is not None and 0 <= height - wave["h"] <= self.cfg.cooldown_blocks

    def _block_alerted(self, key: str, height: int | None) -> bool:
        """Об активе уже был алерт по блоку (правило 1 или ранний сигнал), и его волна жива."""
        return height is not None and any(self._wave_alive(f"{w}:{key}", height) for w in ("item", "early"))

    def _safe_progress(self, key: str, height: int) -> Progress | None:
        # прогресс — дополнительная строка: его сбой не должен останавливать сам алерт
        if self.progress is None:
            return None
        try:
            return self.progress.status(key, height)
        except Exception:
            log.exception("прогресс минта %s: сбой — алерт без прогресса", key)
            return None

    def _progress_text(self, key: str, pace: float | None, height: int | None, mempool_n: int = 0) -> str | None:
        if self.progress is None or height is None or not key.startswith(_MINT_PREFIXES):
            return None
        try:
            return self.progress.line(key, pace, height, mempool_n)
        except Exception:
            log.exception("прогресс минта %s: сбой — алерт без прогресса", key)
            return None

    def _swap_alerts(self, r: BlockReport) -> list[Alert]:
        big = sorted((s for s in r.swaps if s.value >= self.cfg.swap_alert_btc * 1e8), key=lambda s: s.value, reverse=True)
        out: list[Alert] = []
        for s in big[:_SWAP_MAX]:
            ok, _ = self._wave(f"swapbig:{s.txid}", s.value, r.height, fire=True)  # повтор блока не дублирует
            if ok:
                out.append(self._swap_alert(r, s))
        return out

    def _pq_alerts(self, r: BlockReport) -> list[Alert]:
        cfg = self.cfg
        groups: dict[tuple[str, str], list[PostQuantumTx]] = defaultdict(list)
        families: dict[tuple[str, str], list[PostQuantumTx]] = defaultdict(list)
        for p in r.post_quantum:
            families[(p.scheme, p.role)].append(p)
            if p.recipient:
                # схемы нет ни в группе, ни в ключе волны: трата голого замка, чей родитель не скачался,
                # приходит как unknown и иначе оторвалась бы от своего участника или открыла бы ему вторую волну
                groups[(p.role, p.recipient)].append(p)
        fired: list[_PqGroup] = []
        covered: set[str] = set()  # txid из групп участников — страховка их не считает
        for (role, addr), txs in groups.items():
            wave_key = f"pq:{role}:{addr}"
            if len(txs) < cfg.pq_min_txs:
                self._pq_trickle(wave_key, len(txs), r.height)
                continue
            covered.update(p.txid for p in txs)
            prev = self.state.cooldowns.get(wave_key) or {}
            # волну ведём и заглушённым, и свёрнутым в сводку — иначе в следующем блоке они пришли бы как новые
            ok, streak, total = self._pq_wave(wave_key, len(txs), r.height)
            repeats, last_h = self._pq_repeat(wave_key, prev, r.height)
            if not ok and repeats:  # повтор внутри волны без удвоения — всё равно покажем, с какого блока волна
                first = self.state.cooldowns[wave_key].get("first")
                streak = first if first not in (None, r.height) else None
            scheme = self._pq_scheme(wave_key, _main_scheme(txs))
            key = f"pq:{scheme}:{role}:{addr}"
            # повтор на тот же адрес шлём каждый раз, а не только при удвоении волны: важно видеть
            # «повтор ×N, прошлый раз K блоков назад»; при пороге 150 tx это редкость, а не шквал
            if (ok or repeats) and not self._actor_muted(key, role, addr):  # заглушённый не занимает место
                fired.append(_PqGroup(key, scheme, role, addr, txs, streak, total, repeats, last_h))
        fired.sort(key=lambda g: len(g.txs), reverse=True)
        alerts = [self._pq_alert(r, g) for g in fired[:_PQ_MAX_ACTORS]]
        if len(fired) > _PQ_MAX_ACTORS:
            alerts.append(self._pq_batch_alert(r, fired[_PQ_MAX_ACTORS:]))
        # страховка: массовый минт многими людьми — у каждого свой адрес и пара tx, групп участников нет.
        # Считаем только tx вне групп: крупный участник рядом не должен прятать такой минт
        for (scheme, role), txs in families.items():
            rest = [p for p in txs if p.txid not in covered]
            key = f"pq:{scheme}:{role}:*"  # «*», а не голый префикс: mute страховки не глушит участников
            if len(rest) < cfg.pq_scheme_min_txs:
                self._pq_trickle(key, len(rest), r.height)
                continue
            ok, streak, total = self._pq_wave(key, len(rest), r.height)
            if ok:
                alerts.append(self._pq_alert(r, _PqGroup(key, scheme, role, None, rest, streak, total)))
        return alerts

    def _pq_wave(self, key: str, n: int, height: int) -> tuple[bool, int | None, int]:
        """Волна, как у остальных алертов, плюс сколько PQ-транз набралось за всю волну."""
        ok, streak = self._wave(key, n, height, fire=True)
        # fire=True: _wave всегда оставляет волну — новую или продлённую
        return ok, streak, self._pq_count(self.state.cooldowns[key], n, height)

    def _pq_repeat(self, wave_key: str, prev: dict, height: int) -> tuple[int, int | None]:
        """Сколько раз раньше на адрес уже шли массовые PQ и в каком блоке последний раз. Счёт живёт в записи
        волны и переносится в новую волну; тот же блок второй раз (рестарт, реорг) повтором не считается."""
        n, last = prev.get("rep", 0), prev.get("rep_h")
        wave = self.state.cooldowns[wave_key]
        wave["rep"], wave["rep_h"] = (n, last) if last == height else (n + 1, height)
        return (0, None) if last == height else (n, last)

    def _pq_trickle(self, key: str, n: int, height: int) -> None:
        """Блок ниже порога посреди волны: его tx входят во «всего», но волну не продлевают."""
        wave = self.state.cooldowns.get(key)
        if n and wave is not None and 0 <= height - wave["h"] <= self.cfg.cooldown_blocks:
            self._pq_count(wave, n, height)

    @staticmethod
    def _pq_count(wave: dict, n: int, height: int) -> int:
        """Сколько PQ-транз набралось за волну. Тот же блок второй раз (рестарт, реорг на вершине) не прибавляет,
        а заменяет свой прошлый счёт: в другом блоке на этой высоте tx другие."""
        again = wave.get("nh") == height
        wave["n"] = wave.get("n", 0) - (wave.get("nn", 0) if again else 0) + n
        wave["nh"], wave["nn"] = height, n
        return wave["n"]

    def _pq_scheme(self, wave_key: str, scheme: str) -> str:
        """Схема участника: опознанную в блоке запоминаем в волне, вместо unknown берём запомненную —
        чтобы ключ и текст алерта не скакали, когда родитель голого замка не скачался."""
        wave = self.state.cooldowns[wave_key]
        if scheme != "unknown":
            wave["scheme"] = scheme
        return wave.get("scheme", scheme)

    def _actor_muted(self, key: str, role: str, addr: str) -> bool:
        # ключ участника из подвала глушит его при любой схеме: вне волны она снова бывает unknown
        tail = f":{role}:{addr}"
        return self._muted(key) or any(m.startswith("pq:") and m.endswith(tail) for m in self.cfg.mute)

    def _muted(self, key: str) -> bool:
        return any(key.startswith(prefix) for prefix in self.cfg.mute)

    def _wave(
        self, key: str, value: float, height: int, fire: bool, escalate: float | None = None,
    ) -> tuple[bool, int | None]:
        """Учёт волны по ключу; вызывать, когда активность заметна в блоке (прошла абсолютный порог).

        fire — пройден и порог фона: только такой блок открывает волну или поднимает её алертом.
        Возвращает (слать ли алерт, высота начала волны — если это повтор внутри идущей волны).
        """
        wave = self.state.cooldowns.get(key)
        if wave is not None and 0 <= height - wave["h"] <= self.cfg.cooldown_blocks:
            wave["h"], wave["t"] = height, time.time()  # активность ещё здесь — волна продолжается
            if fire and value >= wave["v"] * (escalate or self.cfg.escalate_factor):
                wave["v"] = value
                return True, wave.get("first", height)
            return False, None
        if not fire:
            return False, None
        self.state.cooldowns[key] = {"h": height, "t": time.time(), "v": value, "first": height}
        return True, None

    # --- тексты алертов -------------------------------------------------------------------------
    # Вид у всех один: заголовок — что случилось и главное число, под ним прогресс и ссылки, ниже колонки.
    # Ключ алерта (он нужен для mute) в сообщение не пишем: он в журнале, см. Notifier.send_alerts.

    @staticmethod
    def _usual(share: float, bl: float, base: Baseline) -> str:
        if base.blocks == 0:
            return ""  # фон ещё не набран — сравнивать не с чем
        return "новая активность" if bl < 0.001 else f"{mult(share / bl)} к обычному"

    @staticmethod
    def _cell(*parts: str) -> str:
        """Колонка: значение и пояснение строкой ниже."""
        return "\n".join(p for p in parts if p)

    def _addr(self, addr: str) -> str:
        if ":" in addr:  # не адрес, а описание скрипта
            return f"`{addr}`"
        return link(f"`{short(addr, 8)}`", self.links.address(addr))

    def _block_ref(self, r: BlockReport) -> str:
        return link(f"Блок {num(r.height)}", self.links.block(r.hash or r.height))

    def _refs(self, r: BlockReport, example: str | None = None, streak: int | None = None) -> str:
        parts = [self._block_ref(r)]
        if example:
            parts.append(link("пример tx", self.links.tx(example)))
        if streak:  # повтор внутри волны: сейчас выросло, но началось раньше
            parts.append(f"идёт с блока {num(streak)}")
        return " · ".join(parts)

    @staticmethod
    def _fee_x(r: BlockReport, b: Bucket) -> float | None:
        return fee_premium(b.median_rate, r.median_rate)

    def _rate(self, rate: float | None, fee_x: float | None) -> str:
        return self._cell(satvb(rate), f"переплата {mult(fee_x)}" if fee_x is not None and fee_x >= 1.2 else "")

    def _who(self, wallets: int, count: int, top_share: float) -> str:
        """Толпа или один бот. Кошельки блока — получатели, кошельки потока — плательщики."""
        per_tx = wallets / count if count else 0.0
        kind = ("похоже на бота" if top_share >= 0.8 or per_tx < 0.1
                else "толпа" if wallets >= 20 and per_tx >= 0.5 else "")
        return self._cell(kind, plural(wallets, ("кошелёк", "кошелька", "кошельков")))

    def _asset_lines(
        self, r: BlockReport, key: str, b: Bucket, streak: int | None, since: float | None = None,
    ) -> list[str]:
        refs = self._refs(r, b.example, streak)
        if since is not None:
            refs += f" · в мемпуле с {ts_tag(since)}"
        progress = self._progress_text(key, b.count, r.height)
        return [progress, refs] if progress else [refs]

    def _asset_fields(self, r: BlockReport, b: Bucket, share: float, note: str) -> list[tuple[str, str]]:
        return [
            ("Доля блока", self._cell(pct(share), note)),
            ("Кто", self._who(b.wallets, b.count, b.top_share)),
            ("Комиссия", self._rate(b.median_rate, self._fee_x(r, b))),
        ]

    def _item_alert(
        self, r: BlockReport, key: str, b: Bucket, share: float, bl: float, base: Baseline, streak: int | None,
    ) -> Alert:
        return Alert(
            "item", f"item:{key}", HIGH if share >= self.cfg.item_share * 2 else WARN,
            f"🔥 {human(b.label)} — {num(b.count)} tx", self._asset_lines(r, key, b, streak),
            share, r.height, Links.item(key), self._asset_fields(r, b, share, self._usual(share, bl, base)),
        )

    def _early_alert(
        self, r: BlockReport, key: str, b: Bucket, share: float, sc: EarlyScore, streak: int | None,
    ) -> Alert:
        since = self.stream.first_seen(key) if self.stream is not None else None
        return Alert(
            "early", f"early:{key}", HIGH if sc.points >= 5 else WARN,
            f"🌱 {human(b.label)} — {num(b.count)} tx", self._asset_lines(r, key, b, streak, since),
            float(b.count), r.height, Links.item(key), self._asset_fields(r, b, share, sc.reasons[0]),
        )

    def _progress_alert(self, r: BlockReport, key: str, b: Bucket, p: Progress, mark: int) -> Alert:
        lines = [progress_line(p, b.count, r.height), self._refs(r, b.example)]
        if mark == _CLOSED:
            title, level = f"🏁 {human(b.label)} закрыт", WARN
        else:
            title, level = f"📈 {human(b.label)} — {pct(p.frac or 0.0)} заминчено", WARN if mark >= 90 else INFO
        return Alert("progress", f"progress:{key}:{mark}", level, title, lines, p.frac or 0.0, r.height, Links.item(key))

    def _swap_alert(self, r: BlockReport, s: SwapTx) -> Alert:
        lines = [f"{link(s.label, Links.item(s.key))} · {link('tx', self.links.tx(s.txid))} · {self._block_ref(r)}"]
        return Alert("swapbig", f"swapbig:{s.txid}", WARN, f"🔁 Крупный своп — {btc(s.value)}", lines, s.value / 1e8, r.height)

    def _category_alert(
        self, r: BlockReport, cat: str, b: Bucket, share: float, bl: float, unit: str,
        base: Baseline, streak: int | None,
    ) -> Alert:
        weight = (lambda x: x.vsize) if unit == "места" else (lambda x: x.count)
        inside = sorted(
            ((k, ib) for k, ib in r.items.items() if ib.category == cat), key=lambda kv: weight(kv[1]), reverse=True
        )[:3]
        lines = [f"• {link(human(ib.label), Links.item(k))} — {num(ib.count)} tx" for k, ib in inside]
        lines.append(self._refs(r, None, streak))
        fields = [("Транзакций", num(b.count))]
        if base.blocks:
            fields.append(("Обычно", f"{pct(bl)} {unit}"))
        fields.append(("Комиссия", self._rate(b.median_rate, self._fee_x(r, b))))
        title = f"📦 {CATEGORY_LABELS.get(cat, cat)} забивают блок — {pct(share)} {unit}"
        return Alert("category", f"cat:{cat}", WARN, title, lines, share, r.height, fields=fields)

    def _pattern_alert(
        self, r: BlockReport, fp: str, b: Bucket, share: float, bl: float, base: Baseline, streak: int | None,
    ) -> Alert:
        lines = [f"`{fp}`"]
        if (top := b.top_recipient()) and top[1] >= max(10, b.count * 0.2):
            lines.append(f"Чаще всего платят на {self._addr(top[0])} — {num(top[1])} tx")
        lines.append(self._refs(r, b.example, streak))
        fields = [
            ("Доля блока", self._cell(pct(share), self._usual(share, bl, base))),
            ("Комиссия", self._rate(b.median_rate, self._fee_x(r, b))),
        ]
        title = f"🔍 Однотипные транзакции, протокол неизвестен — {num(b.count)} tx"
        return Alert("pattern", f"fp:{fp}", WARN, title, lines, share, r.height, fields=fields)

    def _address_alert(self, r: BlockReport, addr: str, cnt: int, share: float, streak: int | None) -> Alert:
        title = f"🎯 Платят на один адрес — {num(cnt)} tx, {pct(share)} блока"
        return Alert("address", f"addr:{addr}", WARN, title, [self._addr(addr), self._refs(r, None, streak)], share, r.height)

    def _block_fee_alert(self, r: BlockReport, base: Baseline, ratio: float, streak: int | None) -> Alert:
        lines = [f"{mult(ratio)} к обычному ({satvb(base.fee)})"]
        payers = sorted(r.items.items(), key=lambda kv: kv[1].fees, reverse=True)[:3]
        if r.has_fees and payers:
            lines.append("Больше всех заплатили: " + ", ".join(
                f"{link(human(b.label), Links.item(k))} {pct(r.fee_share(b))}" for k, b in payers))
        lines.append(self._refs(r, None, streak))
        return Alert("block_fee", "block_fee", HIGH, f"⛽ Дорогой блок — {satvb(r.median_rate)}", lines, ratio, r.height)

    def _pq_alert(self, r: BlockReport, g: _PqGroup) -> Alert:
        txs, n = g.txs, len(g.txs)
        title = f"🛡 Массовые PQ-транзакции — {num(n)} × {pq.describe(g.scheme, g.role)}"
        lines = []
        if g.repeats:
            title += f" · повтор ×{num(g.repeats)}"
            if g.last_h is not None:
                lines.append(f"Прошлый раз — {_blocks_ago(r.height - g.last_h)}")
        if g.streak:
            lines.append(f"Всего за волну {num(g.total)} tx, идёт с блока {num(g.streak)}")
        parents = Counter(p.parent for p in txs if p.parent)
        if parents:
            parent, cnt = parents.most_common(1)[0]
            if cnt >= 2 and cnt * 2 >= n:  # замки нарезали одной транзакцией — похоже на подготовленный минт
                done = "созданы" if g.role == "spend" else "оплачены"
                locks = "Все замки" if cnt == n else f"{num(cnt)} из {num(n)} замков"
                lines.append(f"{locks} {done} одной {link('транзакцией', self.links.tx(parent))}")
        lines.append(self._refs(r, txs[0].txid))
        rates = [p.rate for p in txs if p.rate is not None]
        rate = ("Комиссия", satvb(statistics.median(rates) if rates else None))
        if g.addr:  # у создания замка главный выход помимо замка — сдача: один кошелёк нарезает замки
            fields = [("Куда" if g.role == "spend" else "Сдача", self._addr(g.addr)),
                      ("Сумма", btc(sum(p.amount for p in txs))), rate]
        else:
            fields = [("Получателей", num(len({p.recipient for p in txs if p.recipient}))), rate]
        return Alert("post_quantum", g.key, WARN, title, lines, float(n), r.height, fields=fields)

    def _pq_batch_alert(self, r: BlockReport, rest: list[_PqGroup]) -> Alert:
        """Участники сверх первых _PQ_MAX_ACTORS — одним алертом: массовый минт ботами не должен стать шквалом."""
        n_tx = sum(len(g.txs) for g in rest)
        lines = [
            f"**{num(len(rest))} участников**, у каждого ≥ {num(self.cfg.pq_min_txs)} PQ-транзакций "
            f"на свой адрес — всего {num(n_tx)} tx:"
        ]
        lines += [
            f"• {pq.describe(g.scheme, g.role)} ×{num(len(g.txs))} → {self._addr(g.addr or '?')}"
            + (f" · повтор ×{num(g.repeats)}" if g.repeats else "")
            for g in rest[:_PQ_BATCH_LIST]
        ]
        if len(rest) > _PQ_BATCH_LIST:
            lines.append(f"…и ещё {num(len(rest) - _PQ_BATCH_LIST)}")
        lines.append(self._block_ref(r))
        title = f"🛡 Массовые PQ-транзакции: ещё {num(len(rest))} участников в блоке {num(r.height)}"
        return Alert("post_quantum", "pq:batch", WARN, title, lines, float(n_tx), r.height)

    # --- поток мемпула ---------------------------------------------------------------------------

    def on_stream(
        self, window: MempoolWindow, now: float, namer: Callable[[str, str], str] | None = None,
    ) -> list[Alert]:
        """Минт в мемпуле, до блока: баллы как у правила 7, но кошельки — различные плательщики,
        переплата — к медиане всего окна, волна — по времени (у потока нет блоков)."""
        cfg = self.cfg
        stats = window.stats(now)
        total = sum(s.count for s in stats.values())
        if not total:
            return []
        base = self.baseline()
        med = window.median_rate(now)
        cands = []
        for key, s in stats.items():
            if (s.count < cfg.stream_min_txs or s.category in GENERIC_CATEGORIES or s.category in _NO_EARLY
                    or key in _SKIP_KEYS):
                continue
            fee_x = fee_premium(s.median_rate, med)
            sc = early_score(cfg, cfg.stream_min_txs, s.count, s.count / total, base.item.get(key, 0.0), None,
                             s.payers, s.top_share, fee_x)
            if sc is not None and sc.points >= cfg.early_min_score:
                cands.append((sc, s, fee_x))
        cands.sort(key=lambda c: (c[0].points, c[1].count), reverse=True)
        out: list[Alert] = []
        for sc, s, fee_x in cands:
            key = f"mp:{s.key}"
            # заглушённые не занимают места; о минте уже был алерт по блоку — мемпул его не повторяет
            if self._muted(key) or self._block_alerted(s.key, self.state.last_height):
                continue
            # потолок — на алерты, а не на кандидатов: идущие минты в кулдауне не заслоняют новый;
            # сверх потолка волну только продлеваем, новая откроется на следующем опросе
            if self._time_wave(key, s.count, now, cfg.stream_cooldown_min * 60, _STREAM_ESCALATE,
                               fire=len(out) < _EARLY_MAX):
                label = namer(s.key, s.label) if namer else s.label
                out.append(self._stream_alert(s, label, sc, fee_x))
        return out

    def _time_wave(
        self, key: str, value: float, now: float, cooldown_sec: float, escalate: float, fire: bool = True,
    ) -> bool:
        """Волна по времени: продлевается, пока активность заметна; повтор — при росте в escalate раз.
        fire=False — потолок алертов исчерпан: идущую волну продлеваем, новую не открываем."""
        wave = self.state.cooldowns.get(key)
        if wave is not None and 0 <= now - wave["t"] <= cooldown_sec:
            wave["t"] = now
            if fire and value >= wave["v"] * escalate:
                wave["v"] = value
                return True
            return False
        if not fire:
            return False
        self.state.cooldowns[key] = {"h": 0, "t": now, "v": value}
        return True

    def _stream_alert(self, s: KeyStats, label: str, sc: EarlyScore, fee_x: float | None) -> Alert:
        status = sc.reasons[0]
        lines = [status[0].upper() + status[1:]]
        if pl := self._progress_text(s.key, None, self.state.last_height, s.count):
            lines.append(pl)
        fields = [
            ("Кто", self._who(s.payers, s.count, s.top_share)),
            ("Комиссия", self._rate(s.median_rate, fee_x)),
            ("В мемпуле с", ts_tag(s.first_seen)),
        ]
        title = f"⚡ {human(label)} в мемпуле — {num(s.count)} tx за {self.cfg.stream_window_min:g} мин"
        return Alert("mempool_mint", f"mp:{s.key}", HIGH if sc.points >= 5 else WARN, title, lines, float(s.count),
                     None, Links.item(s.key), fields)

    # --- мемпул и комиссии ------------------------------------------------------------------

    def on_mempool(
        self,
        snap: MempoolSnapshot,
        sampler: Callable[[], list[tuple[str, int]]] | None = None,
        last_block: BlockReport | None = None,
    ) -> list[Alert]:
        cfg = self.cfg
        samples = self.state.mempool_samples
        samples.append([snap.ts, snap.vsize])
        keep_from = snap.ts - max(cfg.mempool_growth_window_min * 60, 3600)
        while samples and samples[0][0] < keep_from:
            samples.pop(0)
        window_from = snap.ts - cfg.mempool_growth_window_min * 60
        window = [v for t, v in samples if t >= window_from]
        growth = snap.vsize - min(window) if window else 0.0

        sample_cache: list[tuple[str, int]] | None = None

        def sample() -> list[tuple[str, int]]:
            # выборка из мемпула стоит ~10 запросов — делаем только если реально шлём алерт
            nonlocal sample_cache
            if sample_cache is None:
                sample_cache = sampler() if sampler else []
            return sample_cache

        alerts: list[Alert] = []
        fee = self.state.fee
        cur = snap.current_fee
        base = self.baseline().fee
        if cur is not None and base:
            if not fee.get("in_spike"):
                threshold = max(cfg.spike_min, cfg.spike_mult * base)
                # подтверждение несколькими опросами подряд: одиночный всплеск проекции не считаем скачком
                fee["pending"] = fee.get("pending", 0) + 1 if cur >= threshold else 0
                if fee["pending"] >= cfg.spike_confirm_polls:
                    fee.clear()
                    fee.update(in_spike=True, start=snap.ts, base=base, threshold=threshold, peak=cur, alerted=cur, calm=0)
                    alerts.append(self._fee_spike_alert(snap, base, sample(), last_block))
            else:
                fee["peak"] = max(fee.get("peak", cur), cur)
                if cur >= fee.get("alerted", cur) * cfg.spike_escalate:
                    fee["alerted"] = cur
                    alerts.append(self._fee_escalate_alert(snap, fee, sample()))
                calm_level = fee.get("threshold", cfg.spike_min) * cfg.spike_end_ratio
                fee["calm"] = fee.get("calm", 0) + 1 if cur <= calm_level else 0
                if fee["calm"] >= cfg.spike_calm_polls:
                    alerts.append(self._fee_end_alert(snap, fee))
                    self.state.fee = {"in_spike": False}

        if growth >= cfg.mempool_growth_vmb * 1e6 and not self._muted("mempool_flood"):
            prev = self.state.cooldowns.get("mempool_flood")
            if prev is None or snap.ts - prev["t"] >= cfg.mempool_flood_cooldown_min * 60:
                self.state.cooldowns["mempool_flood"] = {"h": 0, "t": snap.ts, "v": growth}
                alerts.append(self._flood_alert(snap, growth, sample()))
        return [a for a in alerts if not self._muted(a.key)]

    @staticmethod
    def _fee_head(snap: MempoolSnapshot, base: float) -> str:
        cur = snap.current_fee or 0.0
        line = f"{mult(cur / base)} к обычному ({satvb(base)})"
        if snap.fastest is not None and satvb(snap.fastest) != satvb(cur):
            line += f" · чтобы прошло быстро — {satvb(snap.fastest)}"
        return line

    @staticmethod
    def _sample_line(sample: list[tuple[str, int]], last_block: BlockReport | None = None) -> str | None:
        """Кто гонит комиссии: что заходит в мемпул, а если выборки нет — чем был занят последний блок."""
        if sample:
            return "Сейчас в мемпуле: " + ", ".join(f"{human(label)} ×{num(c)}" for label, c in sample[:3])
        top = last_block.top_items(3, protocol_only=True) if last_block else []
        return "В последнем блоке: " + ", ".join(
            f"{link(human(b.label), Links.item(k))} {pct(last_block.count_share(b))}" for k, b in top) if top else None

    def _recent_blocks(self, now: float, n: int = 3) -> list[tuple[str, str]]:
        """Последние n блоков колонками: когда были и какая была средняя комиссия."""
        out = []
        for e in self.state.history[-n:][::-1]:
            # у записей до 2026-12-11 средней нет — только медиана
            fee = f"средняя {satvb(e['avg'])}" if e.get("avg") is not None else f"медиана {satvb(e.get('fee'))}"
            when = f"{ts_tag(e['t'])}, {duration(max(0.0, now - e['t']))} назад"
            out.append((f"Блок {num(e['h'])}", self._cell(when, fee)))
        return out

    def _fee_spike_alert(
        self, snap: MempoolSnapshot, base: float, sample: list[tuple[str, int]], last_block: BlockReport | None,
    ) -> Alert:
        cur = snap.current_fee or 0.0
        lines = [self._fee_head(snap, base)]
        if who := self._sample_line(sample, last_block):
            lines.append(who)
        return Alert("fee_spike", "fee_spike", HIGH, f"⛽ Скачок комиссий — {satvb(cur)}", lines, cur / base,
                     fields=self._recent_blocks(snap.ts))

    def _fee_escalate_alert(self, snap: MempoolSnapshot, fee: dict, sample: list[tuple[str, int]]) -> Alert:
        cur = snap.current_fee or 0.0
        base = fee.get("base") or 1.0
        lines = [self._fee_head(snap, base), f"Скачок длится {duration(snap.ts - fee.get('start', snap.ts))}"]
        if who := self._sample_line(sample):
            lines.append(who)
        return Alert("fee_escalate", "fee_spike", HIGH, f"⛽ Комиссии растут дальше — {satvb(cur)}", lines, cur / base)

    def _fee_end_alert(self, snap: MempoolSnapshot, fee: dict) -> Alert:
        lines = [f"Пик был {satvb(fee.get('peak'))}, скачок длился {duration(snap.ts - fee.get('start', snap.ts))}"]
        return Alert("fee_end", "fee_spike", INFO, f"✅ Комиссии снова в норме — {satvb(snap.current_fee)}", lines, 0.0)

    def _flood_alert(self, snap: MempoolSnapshot, growth: float, sample: list[tuple[str, int]]) -> Alert:
        lines = [f"Сейчас {vmb(snap.vsize)} · следующий блок {satvb(snap.next_median)}"]
        if who := self._sample_line(sample):
            lines.append(who)
        title = f"🌊 Мемпул быстро растёт — +{vmb(growth)} за {int(self.cfg.mempool_growth_window_min)} мин"
        return Alert("mempool_flood", "mempool_flood", WARN, title, lines, growth)
