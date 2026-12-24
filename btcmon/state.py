"""Состояние между перезапусками: последний блок, фон (история долей), кулдауны, кэш имён рун."""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

log = logging.getLogger(__name__)

STATE_VERSION = 1
HISTORY_LIMIT = 288  # ~2 суток блоков; фон берётся из хвоста длиной baseline_blocks
COOLDOWN_TTL_SEC = 7 * 24 * 3600


@dataclass
class State:
    version: int = STATE_VERSION
    last_height: int | None = None
    last_hash: str | None = None
    history: list[dict] = field(default_factory=list)
    cooldowns: dict[str, dict] = field(default_factory=dict)
    fee: dict = field(default_factory=dict)
    mempool_samples: list[list[float]] = field(default_factory=list)
    rune_names: dict[str, dict] = field(default_factory=dict)
    alkane_names: dict[str, dict] = field(default_factory=dict)  # Alkanes id → имя и методы (Espo)
    digest: dict = field(default_factory=dict)  # накопитель дайджеста текущего периода
    seen_tags: list[str] = field(default_factory=list)  # метки протоколов (meta:/opnet:), уже попавшие в дайджест
    brc20_deploys: dict[str, dict] = field(default_factory=dict)  # BRC-20, деплой которых видели: для прогресса минта
    path: Path | None = field(default=None, repr=False, compare=False)

    @classmethod
    def load(cls, path: Path | None) -> State:
        state = cls(path=path)
        if path is None or not path.exists():
            return state
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            backup = path.with_suffix(f".broken-{int(time.time())}")
            log.error("state повреждён (%s), начинаю с нуля; старый файл → %s", e, backup.name)
            path.replace(backup)
            return state
        if data.get("version") != STATE_VERSION:
            log.warning("state другой версии — начинаю с нуля")
            return state
        for f in fields(cls):
            if f.name != "path" and f.name in data:
                setattr(state, f.name, data[f.name])
        return state

    def save(self) -> None:
        if self.path is None:
            return
        self._prune()
        data = asdict(self)
        data.pop("path", None)
        tmp = self.path.with_suffix(".tmp")
        # errors="replace": строка, которую UTF-8 не кодирует (одиночный суррогат), не должна выключать
        # сохранение — иначе после рестарта старый last_height и повтор уже отправленных алертов
        tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8",
                       errors="replace")
        os.replace(tmp, self.path)  # атомарно: при падении не останемся с половиной файла

    def _prune(self) -> None:
        del self.history[:-HISTORY_LIMIT]
        cutoff = time.time() - COOLDOWN_TTL_SEC
        for key in [k for k, v in self.cooldowns.items() if v.get("t", 0) < cutoff]:
            del self.cooldowns[key]


def append_jsonl(path: Path, record: dict) -> None:
    with path.open("a", encoding="utf-8", errors="replace") as f:
        f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
