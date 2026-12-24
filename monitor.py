#!/usr/bin/env python3
"""BTC монитор: однородная активность в блоках, скачки комиссий, алерты в Discord.

    python monitor.py                         мониторинг (Ctrl+C — стоп)
    python monitor.py --dry-run               то же, но алерты только в консоль
    python monitor.py --block 840000          разобрать блок и показать, какие алерты бы сработали
    python monitor.py --block 840000-840003 --warmup 6   диапазон + фон по 6 блокам до него
    python monitor.py --block tip --send      последний блок, алерты отправить в Discord
    python monitor.py --test-discord          проверить вебхук
"""

from __future__ import annotations

import argparse
import logging
import logging.handlers
import sys
import time
from collections import Counter
from pathlib import Path

if sys.version_info < (3, 11):  # tomllib и синтаксис ниже требуют 3.11+; проверяем до импорта пакета
    sys.exit(f"Нужен Python 3.11+, сейчас {sys.version_info[0]}.{sys.version_info[1]}")

from btcmon import pq
from btcmon.analyzer import Analyzer, BlockReport
from btcmon.api import ApiError, MempoolAPI
from btcmon.chain import ParseError
from btcmon.config import Config, ConfigError, load_config
from btcmon.detector import Detector, fetch_snapshot
from btcmon.fmt import Links, num, pct, satvb
from btcmon.notify import Notifier, report_text
from btcmon.progress import Brc20Book, MintProgress, RuneProgress
from btcmon.state import State, append_jsonl
from btcmon.stream import MempoolStream, MempoolWindow
from btcmon.watchdog import Digest, Watchdog

ROOT = Path(__file__).resolve().parent
MAX_RANGE = 50
log = logging.getLogger("btcmon")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # cp1251/cp866 консоли Windows
        except (AttributeError, ValueError):
            pass
    args = _parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    if not args.config.exists():
        log.warning("нет %s — работаю на настройках по умолчанию (см. config.example.toml)", args.config)
    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        log.error("конфиг: %s", e)
        return 2
    log_file = args.log_file or cfg.log_file
    if log_file:
        handler = logging.handlers.RotatingFileHandler(
            _resolve(log_file), maxBytes=5_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
        logging.getLogger().addHandler(handler)

    api = MempoolAPI(cfg.api_base, cfg.raw_api_base or None, min_interval=cfg.request_min_interval,
                     ord_base_url=cfg.ord_api_base or None, alkanes_api_url=cfg.alkanes_api or None)
    links = Links(cfg.explorer_url)
    try:
        if args.test_discord:
            return _test_discord(cfg, links)
        if args.block:
            return _run_blocks(args, cfg, api, links)
        return Monitor(cfg, api, links, dry_run=args.dry_run).run()
    except KeyboardInterrupt:
        log.info("остановлено")
        return 130
    except (ApiError, ParseError) as e:  # разовые режимы: понятная ошибка вместо трейсбека
        log.error("%s", e)
        return 1


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="BTC монитор состава блоков и комиссий с алертами в Discord")
    p.add_argument("-c", "--config", type=Path, default=ROOT / "config.toml", help="путь к config.toml")
    p.add_argument("--dry-run", action="store_true", help="не слать в Discord, печатать алерты в консоль")
    p.add_argument("--block", metavar="SPEC", help="разобрать блок: высота, диапазон A-B или tip")
    p.add_argument("--warmup", type=int, default=0, metavar="N", help="с --block: набрать фон по N блокам до диапазона")
    p.add_argument("--send", action="store_true", help="с --block: отправить алерты в Discord")
    p.add_argument("--test-discord", action="store_true", help="отправить тестовое сообщение в вебхук")
    p.add_argument("--log-file", metavar="PATH", help="дублировать лог в файл (с ротацией) — для фонового запуска")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def _resolve(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else ROOT / p


def _block_summary(r: BlockReport, alerts: int) -> str:
    top = ", ".join(f"{b.label} {pct(r.count_share(b))}" for _, b in r.top_items(3, protocol_only=True)) or "—"
    # одиночные PQ-транзакции алерт не шлют — в логе их всё равно видно
    kinds = Counter(pq.describe(p.scheme, p.role) for p in r.post_quantum)
    pq_part = " · PQ: " + ", ".join(f"{k} ×{n}" for k, n in kinds.most_common()) if kinds else ""
    return (
        f"блок {num(r.height)} · {r.pool} · {num(r.tx_count)} tx · медиана {satvb(r.median_rate)} · "
        f"топ: {top}{pq_part} · алертов: {alerts}"
    )


def _attach_progress(cfg: Config, api: MempoolAPI, analyzer: Analyzer, detector: Detector, state: State) -> Brc20Book:
    """Прогресс минта в алертах: руны — по ordinals.com (если не выключен), BRC-20 — по своей книге деплоев."""
    book = Brc20Book(state)
    runes = RuneProgress(analyzer.runes, api) if cfg.ord_api_base else None
    detector.progress = MintProgress(runes, book)
    return book


# --- разовый разбор блоков ------------------------------------------------------------------------

def _run_blocks(args: argparse.Namespace, cfg: Config, api: MempoolAPI, links: Links) -> int:
    try:
        start, end = _parse_range(args.block, api)
    except ValueError as e:
        log.error("--block: %s", e)
        return 2
    state = State()  # в памяти: боевой state.json не трогаем
    analyzer = Analyzer(api, state.rune_names, cfg.resolve_rune_names, state.alkane_names, bool(cfg.alkanes_api))
    detector = Detector(cfg, state, links)
    book = _attach_progress(cfg, api, analyzer, detector, state)
    notifier = Notifier(cfg, links, dry_run=not args.send)
    if args.send and not cfg.webhook_url:
        log.error("--send: не задан webhook_url")
        return 2

    for h in range(max(0, start - args.warmup), start):
        log.info("фон: блок %s", num(h))
        report = analyzer.analyze(h)
        book.on_block(report)
        detector.record(report)
    for h in range(start, end + 1):
        report = analyzer.analyze(h)
        book.on_block(report)
        state.last_height = h  # строка прогресса в алертах потока берёт высоту отсюда
        print(report_text(report))
        alerts = detector.on_block(report)
        detector.record(report)
        if alerts:
            notifier.send_alerts(alerts)
        else:
            print("\n    алертов нет")
    return 0


def _parse_range(spec: str, api: MempoolAPI) -> tuple[int, int]:
    spec = spec.strip().lower()
    if spec == "tip":
        tip = api.tip_height()
        return tip, tip
    a, sep, b = spec.partition("-")
    start = int(a)
    end = int(b) if sep else start
    if end < start:
        raise ValueError("конец диапазона меньше начала")
    if end - start + 1 > MAX_RANGE:
        raise ValueError(f"не больше {MAX_RANGE} блоков за раз")
    return start, end


def _test_discord(cfg: Config, links: Links) -> int:
    if not cfg.webhook_url:
        log.error("webhook_url не задан: config.toml → [discord] webhook_url или env DISCORD_WEBHOOK_URL")
        return 2
    ok = Notifier(cfg, links).send_text(
        "✅ BTC Monitor подключён",
        ["Тестовое сообщение: вебхук работает.", f"Источник данных: {cfg.api_base}"],
    )
    log.info("тест Discord: %s", "доставлено" if ok else "НЕ доставлено")
    return 0 if ok else 1


# --- боевой цикл ----------------------------------------------------------------------------------

class Monitor:
    def __init__(self, cfg: Config, api: MempoolAPI, links: Links, dry_run: bool) -> None:
        self.cfg = cfg
        self.api = api
        self.links = links
        self.state = State.load(_resolve(cfg.state_file))
        self.analyzer = Analyzer(api, self.state.rune_names, cfg.resolve_rune_names, self.state.alkane_names,
                                 bool(cfg.alkanes_api))
        self.detector = Detector(cfg, self.state, links)
        self.book = _attach_progress(cfg, api, self.analyzer, self.detector, self.state)
        if not dry_run and not cfg.webhook_url:
            log.warning("webhook_url не задан — алерты пойдут только в консоль")
        self.notifier = Notifier(cfg, links, dry_run=dry_run or not cfg.webhook_url)
        self.blocks_log = _resolve(cfg.blocks_log) if cfg.blocks_log else None
        self.last_report: BlockReport | None = None
        self.watchdog = Watchdog(cfg, time.time())
        self.digest = Digest(cfg, self.state)
        self.window: MempoolWindow | None = None
        self.stream: MempoolStream | None = None
        if cfg.stream_enabled and MempoolStream.available():
            self.window = MempoolWindow(cfg.stream_window_min * 60)
            # высота следующего блока: руны и прочие протоколы включаются по высоте
            self.stream = MempoolStream(cfg.stream_url, self.window, lambda: (self.state.last_height or 0) + 1)
            self.detector.stream = self.window
        elif cfg.stream_enabled:
            log.warning("пакет websockets не установлен — поток мемпула выключен (pip install websockets)")

    def run(self) -> int:
        if self.state.last_height is None:
            self._bootstrap()
        base = self.detector.baseline()
        log.info("старт: блок %s, фон по %d блокам, медиана комиссий %s",
                 self.state.last_height, base.blocks, satvb(base.fee))
        self.notifier.send_text(
            "🟢 BTC Monitor запущен",
            [f"Слежу с блока {num(self.state.last_height or 0)} · обычная комиссия {satvb(base.fee)}",
             *([] if self.stream else ["⚠️ Поток мемпула выключен: минты видны только в блоках"])],
        )
        self.digest.start(time.time(), set(base.item))
        if self.stream:
            self.stream.start()
        next_fee_poll = 0.0
        try:
            while True:
                try:
                    self._process_new_blocks()
                    if time.monotonic() >= next_fee_poll:
                        next_fee_poll = time.monotonic() + self.cfg.fee_poll_interval
                        self._poll_fees()
                    self._poll_stream()
                    self.watchdog.api_ok(time.time())
                except ApiError as e:
                    self.watchdog.api_fail(time.time())
                    log.warning("цикл: %s", e)
                except ParseError as e:
                    log.warning("цикл: %s", e)
                except Exception:  # демон не должен падать от одного кривого блока
                    log.exception("неожиданная ошибка, продолжаю")
                try:
                    self._service(time.time())
                except Exception:
                    log.exception("сторож/дайджест: ошибка, продолжаю")
                time.sleep(self.cfg.poll_interval)
        finally:
            if self.stream:
                self.stream.stop()
            self.state.save()

    def _poll_stream(self) -> None:
        """Минт в мемпуле — по окну потока, до того как он попадёт в блок."""
        if self.window is None:
            return
        alerts = self.detector.on_stream(self.window, time.time(), self.analyzer.asset_label)
        if alerts:
            self.digest.on_alerts(alerts)
            self.notifier.send_alerts(alerts)
            self.state.save()

    def _mempool_sample(self, height: int) -> list[tuple[str, int]]:
        """Что заходит в мемпул: из окна потока (все tx за N минут), без потока — выборка свежих tx."""
        if self.stream is not None and self.window is not None and self.stream.alive:
            top = self.window.top_labels(time.time(), 5)
            return [(self.analyzer.asset_label(key, label), n) for key, label, n in top]
        return self.analyzer.sample_mempool(height, self.cfg.mempool_sample)

    def _service(self, now: float) -> None:
        """Сторож (тишина блоков, падения API) и дайджест — служебные сообщения в основной канал."""
        for n in self.watchdog.check(now):
            self.notifier.send_text(n.title, n.lines, n.level)
        if self.digest.due(now):
            n = self.digest.flush(now, set(self.detector.baseline().item))
            self.notifier.send_text(n.title, n.lines, n.level)
            self.state.save()

    def _bootstrap(self) -> None:
        tip = self.api.tip_height()
        n = max(1, self.cfg.bootstrap_blocks)
        log.info("первый запуск: набираю фон по %d последним блокам…", n)
        for h in range(tip - n + 1, tip + 1):
            try:
                report = self.analyzer.analyze(h)
            except (ApiError, ParseError) as e:
                log.warning("фон: блок %s пропущен (%s)", h, e)
                continue
            self.book.on_block(report)
            self.detector.record(report)
            self.last_report = report
            self.state.last_height, self.state.last_hash = h, report.hash
            log.info("фон: %s", _block_summary(report, 0))
        if self.state.last_height is None:
            self.state.last_height = tip  # фон не набрался — начнём со следующего блока
        self.state.save()

    def _process_new_blocks(self) -> None:
        tip_hash = self.api.tip_hash()
        if tip_hash == self.state.last_hash:
            return
        tip = self.api.tip_height()
        last = self.state.last_height if self.state.last_height is not None else tip - 1
        # узлы за балансировщиком расходятся: высота от отставшего узла ниже обработанной, или хэш вершины
        # уже от следующего блока, а высота старая. Блок уже разобран, повтор дал бы дубли алертов.
        # Реорг на вершине — только если сменился сам блок на этой высоте (запрос лишь в этом редком случае)
        if tip < last or (tip == last and self.api.block_hash(tip) == self.state.last_hash):
            log.debug("вершина %s не новее обработанной %s — жду, пока API догонит", tip, last)
            return
        first = last + 1 if tip > last else tip  # tip > last — новые блоки; tip == last — реорг на вершине
        if tip - first + 1 > self.cfg.max_catchup_blocks:
            skipped = tip - first + 1 - self.cfg.max_catchup_blocks
            log.warning("монитор простаивал: пропускаю %d старых блоков", skipped)
            first = tip - self.cfg.max_catchup_blocks + 1
        for h in range(first, tip + 1):
            report = self.analyzer.analyze(h)
            self.book.on_block(report)  # до правил: строка прогресса BRC-20 учитывает минты этого блока
            alerts = self.detector.on_block(report)
            base = self.detector.baseline()  # фон до записи текущего блока — для ленты
            self.detector.record(report)
            self.state.last_height, self.state.last_hash = h, report.hash
            self.last_report = report
            self.watchdog.block_seen(time.time(), h)
            self.digest.on_block(report)
            self.digest.on_alerts(alerts)
            log.info(_block_summary(report, len(alerts)))
            self.notifier.send_alerts(alerts)
            self.notifier.send_feed(report, base)
            if self.blocks_log:
                append_jsonl(self.blocks_log, report.to_log(self.cfg.log_min_item_txs))
            self.state.save()

    def _poll_fees(self) -> None:
        snap = fetch_snapshot(self.api)
        height = (self.state.last_height or 0) + 1
        alerts = self.detector.on_mempool(
            snap,
            sampler=lambda: self._mempool_sample(height),
            last_block=self.last_report,
        )
        log.debug("мемпул: %.1f vMB, след. блок %s", snap.vsize / 1e6, satvb(snap.next_median))
        if alerts:
            self.digest.on_alerts(alerts)
            self.notifier.send_alerts(alerts)
            self.state.save()


if __name__ == "__main__":
    sys.exit(main())
