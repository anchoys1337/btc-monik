"""Конфиг: config.toml + переменные окружения. Все пороги алертов живут здесь."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

# Порог доли МЕСТА в блоке (vsize), с которого категория считается "забившей блок"
DEFAULT_CATEGORY_SHARE = {
    "runes": 0.35,
    "alkanes": 0.35,
    "inscription": 0.35,
    "brc20": 0.25,
    "ord_json": 0.25,
    "stamps": 0.15,
    "op_return": 0.30,
    "consolidation": 0.60,  # фон по бэктесту: p50 26%, p90 48% места
}


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    # [discord]
    webhook_url: str = ""
    feed_webhook_url: str = ""
    # каналы по видам алертов; "" — в webhook_url. Служебное (старт, сторож, дайджест) — всегда в webhook_url
    webhook_degen: str = ""  # ранние сигналы, минты в мемпуле, прогресс минтов
    webhook_blocks: str = ""  # состав блока, PQ, крупные свопы
    webhook_fees: str = ""  # комиссии и флуд мемпула
    mention: str = ""
    username: str = "BTC Monitor"

    # [source]
    api_base: str = "https://mempool.space/api"
    raw_api_base: str = "https://blockstream.info/api"
    explorer_url: str = "https://mempool.space"
    ord_api_base: str = "https://ordinals.com"  # прогресс минта рун (сколько раз заминчено); "" — выключить
    alkanes_api: str = "https://api.alkanode.com/rpc"  # имена Alkanes (Espo, JSON-RPC); "" — выключить
    poll_interval: float = 15.0
    fee_poll_interval: float = 60.0
    request_min_interval: float = 0.3

    # [analysis]
    baseline_blocks: int = 36
    bootstrap_blocks: int = 6
    max_catchup_blocks: int = 6
    resolve_rune_names: int = 8
    state_file: str = "state.json"
    blocks_log: str = "blocks.jsonl"
    log_file: str = ""
    log_min_item_txs: int = 10  # в blocks.jsonl — все протокольные активы от стольких tx

    # [service]
    watchdog_no_block_min: float = 90.0  # нет нового блока столько минут — алерт
    watchdog_api_fail_min: float = 15.0  # API падает подряд столько минут — алерт
    digest_hours: float = 6.0  # дайджест (он же heartbeat) раз в N часов; 0 — выкл

    # [homogeneity]
    cooldown_blocks: int = 24  # волна кончается, если активности не было столько блоков (~4 ч)
    escalate_factor: float = 2.0
    item_share: float = 0.12
    item_min_txs: int = 150
    item_baseline_mult: float = 2.0
    category_share: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_CATEGORY_SHARE))
    category_baseline_mult: float = 2.0
    pattern_share: float = 0.15
    pattern_min_txs: int = 200
    pattern_baseline_mult: float = 3.0
    address_share: float = 0.10
    address_min_txs: int = 200
    mute: list[str] = field(default_factory=list)  # префиксы ключей алертов (ключ — в журнале: «алерт <ключ> | заголовок»)

    # [early] — ранние сигналы: новый/растущий актив, пока он ещё не забил блок (правило 7)
    early_min_txs: int = 40
    early_new_share: float = 0.002  # фон ниже — актив «новый»
    early_rise_max_base: float = 0.02  # «растущий»: фон ниже этого и доля ≥ early_rise_mult × фон
    early_rise_mult: float = 5.0
    early_min_score: int = 3  # баллы для алерта; HIGH — от 5
    early_escalate: float = 3.0  # повтор внутри волны — при росте tx во столько раз
    swap_alert_btc: float = 10.0  # крупный своп THORChain/Maya/LI.FI (правило 8)

    # [stream] — поток мемпула по WebSocket (нужен пакет websockets; без него поток выключен)
    stream_enabled: bool = True
    stream_url: str = "wss://mempool.space/api/v1/ws"
    stream_window_min: float = 10.0  # окно: что заходило в мемпул за последние N минут
    stream_min_txs: int = 50  # «минт в мемпуле» — от стольких tx одного актива в окне
    stream_cooldown_min: float = 60.0  # волна по времени: тишина дольше — следующий всплеск новый

    # [post_quantum] — одиночные PQ-транзакции это эксперименты, алерт только на массовую активность
    # порог 150 на оба правила: при 5/20 и 15/60 алерт приходил почти каждый блок — шли волны трат PQSB
    pq_min_txs: int = 150  # столько PQ-транз в блоке платят на один адрес (кто-то массово тратит замки, минт)
    pq_scheme_min_txs: int = 150  # страховка: столько PQ-транз одной схемы в блоке на разные адреса

    # [fees]
    spike_mult: float = 3.0
    spike_min: float = 6.0
    spike_confirm_polls: int = 3
    spike_end_ratio: float = 0.6
    spike_escalate: float = 2.0
    spike_calm_polls: int = 3
    block_fee_mult: float = 3.0
    mempool_growth_vmb: float = 15.0
    mempool_growth_window_min: float = 30.0
    mempool_flood_cooldown_min: float = 60.0
    mempool_sample: int = 10


def load_config(path: Path | None) -> Config:
    cfg = Config()
    if path is not None and path.exists():
        with path.open("rb") as f:
            try:
                data = tomllib.load(f)
            except tomllib.TOMLDecodeError as e:
                raise ConfigError(f"{path}: {e}") from e
        _apply(cfg, data, path)
    # секреты удобнее держать в окружении, а не в файле
    cfg.webhook_url = os.environ.get("DISCORD_WEBHOOK_URL", cfg.webhook_url).strip()
    cfg.feed_webhook_url = os.environ.get("DISCORD_FEED_WEBHOOK_URL", cfg.feed_webhook_url).strip()
    for name in ("degen", "blocks", "fees"):
        attr = f"webhook_{name}"
        setattr(cfg, attr, os.environ.get(f"DISCORD_WEBHOOK_{name.upper()}", getattr(cfg, attr)).strip())
    _validate(cfg)
    return cfg


def _apply(cfg: Config, data: dict, path: Path) -> None:
    known = {f.name for f in fields(Config)}
    for section, values in data.items():
        if not isinstance(values, dict):
            raise ConfigError(f"{path}: ожидалась секция [{section}]")
        for key, value in values.items():
            if key not in known:
                raise ConfigError(f"{path}: неизвестный параметр [{section}] {key}")
            current = getattr(cfg, key)
            if isinstance(current, list):
                if not isinstance(value, list):
                    raise ConfigError(f"{path}: [{section}] {key} должен быть списком")
                setattr(cfg, key, [str(v) for v in value])
                continue
            if isinstance(current, dict):
                if not isinstance(value, dict):
                    raise ConfigError(f"{path}: [{section}] {key} должен быть таблицей")
                current.update({str(k): float(v) for k, v in value.items()})
                continue
            try:
                # TOML отдаёт 5 вместо 5.0 — приводим к типу дефолта
                setattr(cfg, key, type(current)(value))
            except (TypeError, ValueError) as e:
                raise ConfigError(f"{path}: [{section}] {key} = {value!r}: {e}") from e


def _validate(cfg: Config) -> None:
    for name in ("webhook_url", "feed_webhook_url", "webhook_degen", "webhook_blocks", "webhook_fees"):
        url = getattr(cfg, name)
        if url and not url.startswith("https://"):
            raise ConfigError(f"{name} должен начинаться с https://")
    for name in ("ord_api_base", "alkanes_api"):
        url = getattr(cfg, name)
        if url and not url.startswith("https://"):
            raise ConfigError(f"{name} должен начинаться с https:// (или пусто — выключить)")
    if cfg.poll_interval < 5:
        raise ConfigError("poll_interval < 5 сек — публичный API за такое банит")
    if cfg.baseline_blocks < 3:
        raise ConfigError("baseline_blocks должен быть >= 3")
    if cfg.pq_min_txs < 1 or cfg.pq_scheme_min_txs < 1:
        raise ConfigError("pq_min_txs и pq_scheme_min_txs должны быть >= 1")
    if not cfg.stream_url.startswith("wss://"):
        raise ConfigError("stream_url должен начинаться с wss://")
    if cfg.stream_window_min <= 0 or cfg.stream_min_txs < 1 or cfg.stream_cooldown_min <= 0:
        raise ConfigError("stream_window_min и stream_cooldown_min > 0, stream_min_txs >= 1")
    if cfg.digest_hours < 0 or cfg.watchdog_no_block_min <= 0 or cfg.watchdog_api_fail_min <= 0:
        raise ConfigError("digest_hours >= 0, watchdog_no_block_min и watchdog_api_fail_min > 0")
    if cfg.early_min_txs < 1 or cfg.early_min_score < 1 or cfg.early_escalate <= 1:
        raise ConfigError("early_min_txs и early_min_score должны быть >= 1, early_escalate > 1")
