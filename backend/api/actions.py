"""Operator actions: commands a person starts from the screen, executed by the node agents.

The service never connects to a node and never accepts a command from the browser. The screen sends
the ID of a measure or of a prepared weakness; the command comes from the measure itself. The node
picks it up with its own token and checks it once more against the allowlist built into the agent.
Nothing starts without a person: `AUTO_REMEDIATE=false`.
"""

from __future__ import annotations

import re
import threading
import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Literal

from pydantic import Field

from backend.api.errors import ApiProblem, bad_request, conflict, not_found
from backend.contracts import (
    ActionKind,
    ActionsResponse,
    ActionStatus,
    AgentTask,
    AgentTaskResult,
    CatalogConfig,
    InventoryConfig,
    LabAction,
    RemediationMeasureSpec,
    StrictModel,
    WeaknessInfo,
    utc_now,
    validate_no_secret_keys_or_values,
)
from backend.snapshots import Database

STAGE_TIMEOUT = timedelta(seconds=30)
START_MARGIN_SEC = 5.0  # a command started later than this could end after the timeout
JOURNAL_SIZE = 20

_REMEDIATE_COMMAND = re.compile(
    r"docker exec lab-(?P<node>[a-z]+) /usr/local/bin/lab-remediate\.sh "
    r"(?P<args>[A-Za-z0-9:+/_-]+(?: [A-Za-z0-9:+/_-]+){0,2})"
)
_PUBLIC_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/=]{68} jury-copied-key")
_PREVIOUS_OUTPUT = "{public_key}"


class Step(StrictModel):
    """One command for one node. Steps of a later stage wait for all earlier ones."""

    id: str = Field(default_factory=lambda: f"tsk-{uuid.uuid4().hex}")
    node_id: str
    tool: Literal["remediate", "weakness"]
    args: list[str]
    stage: int = 0
    status: Literal["waiting", "sent", "done", "failed"] = "waiting"


class ActionRecord(StrictModel):
    """Stored action with the commands that undo it."""

    view: LabAction
    steps: list[Step]
    undo_steps: list[Step] = Field(default_factory=list)
    stage_started_at: datetime


class _Weakness(StrictModel):
    title: str
    expected: str
    apply: list[Step]
    undo: list[Step]


def _weak(node_id: str, action: str, name: str, *extra: str, stage: int = 0) -> Step:
    return Step(node_id=node_id, tool="weakness", args=[action, name, *extra], stage=stage)


def _simple(name: str, node_id: str, title: str, expected: str) -> _Weakness:
    return _Weakness(
        title=title,
        expected=expected,
        apply=[_weak(node_id, "apply", name)],
        undo=[_weak(node_id, "undo", name)],
    )


WEAKNESSES: dict[str, _Weakness] = {
    "copy-key": _Weakness(
        title="Скопировать закрытый ключ на dev",
        expected="Появится путь через dev и bak",
        apply=[
            _weak("dev", "apply", "copy-key-source"),
            _weak("bak", "apply", "copy-key-target", _PREVIOUS_OUTPUT, stage=1),
        ],
        undo=[
            _weak("bak", "undo", "copy-key-target"),
            _weak("dev", "undo", "copy-key-source"),
        ],
    ),
    "trust-key": _simple(
        "trust-key", "bak", "Доверить узлу bak ключ рабочего места", "Появится короткий путь"
    ),
    "new-account": _simple(
        "new-account",
        "bak",
        "Создать учётную запись temp на bak",
        "Система спросит, совпадает ли пароль: сама она пароли не читает",
    ),
    "open-key-web": _simple(
        "open-key-web",
        "web",
        "Включить SSH на веб-сервере",
        "Появится вход на web по ключу рабочего места",
    ),
    "ssh-port": _simple(
        "ssh-port", "app", "Перенести SSH на app на порт 2222", "Новых путей не будет"
    ),
    "from-limit": _simple(
        "from-limit", "app", "Ограничить ключ ws на app одним адресом", "Новых путей не будет"
    ),
}


def parse_measure_command(command: str, node_id: str) -> Step | None:
    """Turn a measure instruction into a step; None for a manual or forbidden instruction."""
    match = _REMEDIATE_COMMAND.fullmatch(command.strip())
    if match is None or match["node"] != node_id:
        return None
    return Step(node_id=node_id, tool="remediate", args=match["args"].split(" "))


def _fresh(steps: Sequence[Step], *, stage: int | None = None) -> list[Step]:
    """Copies with new IDs, ready to run again."""
    return [
        Step(
            node_id=s.node_id,
            tool=s.tool,
            args=list(s.args),
            stage=s.stage if stage is None else stage,
        )
        for s in steps
    ]


def _safe_output(text: str) -> str:
    """Error text of a node, printable and without anything that looks like a secret."""
    cleaned = "".join(ch for ch in text if ch.isprintable()).strip()[:200]
    try:
        validate_no_secret_keys_or_values(cleaned, field_path="output")
    except ValueError:
        return ""
    return cleaned


class ActionService:
    """Queue of operator actions: one at a time, every command is handed out at most once."""

    def __init__(
        self, db: Database, inventory: InventoryConfig, catalog: CatalogConfig, *, enabled: bool
    ) -> None:
        self._db = db
        self._catalog = catalog
        self._nodes = {node.id for node in inventory.nodes}
        self._lock = threading.RLock()
        self._records: dict[str, ActionRecord] | None = None
        self.enabled = enabled

    # -------------------------------------------------------------- storage

    def _all(self) -> dict[str, ActionRecord]:
        if self._records is None:
            stored = self._db.list_action_payloads()
            records = [ActionRecord.model_validate_json(payload) for payload in stored]
            self._records = {r.view.id: r for r in records}
        return self._records

    def _save(self, record: ActionRecord) -> None:
        self._all()[record.view.id] = record
        self._db.save_action_payload(
            record.view.id, record.view.created_at, record.model_dump_json()
        )

    # -------------------------------------------------------------- progress

    def _finish(self, record: ActionRecord, status: ActionStatus, message: str) -> None:
        record.view = record.view.model_copy(
            update={
                "status": status,
                "message": message,
                "finished_at": utc_now(),
                "can_undo": bool(record.undo_steps),
            }
        )
        self._save(record)
        if status != "done":
            return
        for other in list(self._all().values()):
            restored = record.view.kind == "restore" and other.view.created_at < (
                record.view.created_at
            )
            if other.view.can_undo and (restored or other.view.id == record.view.undoes_id):
                other.view = other.view.model_copy(update={"can_undo": False, "undone": True})
                self._save(other)

    def _active(self) -> ActionRecord | None:
        """The unfinished action, after closing one whose nodes did not answer in time."""
        for record in self._all().values():
            if record.view.status != "running":
                continue
            if utc_now() - record.stage_started_at <= STAGE_TIMEOUT:
                return record
            silent = sorted({s.node_id for s in self._current_steps(record)})
            self._finish(record, "failed", f"Нет ответа от узлов: {', '.join(silent)}")
        return None

    @staticmethod
    def _current_steps(record: ActionRecord) -> list[Step]:
        """Unfinished steps of the earliest unfinished stage."""
        open_steps = [s for s in record.steps if s.status in ("waiting", "sent")]
        stage = min((s.stage for s in open_steps), default=0)
        return [s for s in open_steps if s.stage == stage]

    # -------------------------------------------------------------- operator side

    def overview(self) -> ActionsResponse:
        """Journal and prepared weaknesses for the screen."""
        if not self.enabled:
            return ActionsResponse(enabled=False)
        with self._lock:
            self._active()
            newest = sorted(self._all().values(), key=lambda r: r.view.created_at, reverse=True)
            present = {
                r.view.target_ids[0]: r.view.id
                for r in newest
                if r.view.kind == "weakness" and r.view.can_undo
            }
            return ActionsResponse(
                enabled=True,
                items=[r.view for r in newest[:JOURNAL_SIZE]],
                weaknesses=[
                    WeaknessInfo(
                        id=name,
                        title=item.title,
                        expected=item.expected,
                        action_id=present.get(name),
                    )
                    for name, item in WEAKNESSES.items()
                ],
            )

    def _start(
        self,
        kind: ActionKind,
        title: str,
        target_ids: list[str],
        steps: list[Step],
        undo_steps: list[Step],
        undoes_id: str | None = None,
    ) -> LabAction:
        if not self.enabled:
            raise ApiProblem(
                403,
                "actions_disabled",
                "Выполнение команд с экрана выключено. Выполните команду в терминале",
            )
        if self._active() is not None:
            raise conflict("Предыдущая команда ещё выполняется, подождите несколько секунд")
        now = utc_now()
        view = LabAction(
            id=f"act-{uuid.uuid4().hex[:12]}",
            kind=kind,
            title=title,
            target_ids=target_ids,
            node_ids=sorted({s.node_id for s in steps}),
            status="running",
            created_at=now,
            undoes_id=undoes_id,
        )
        self._save(
            ActionRecord(view=view, steps=steps, undo_steps=undo_steps, stage_started_at=now)
        )
        return view

    def apply_measures(self, measures: list[RemediationMeasureSpec]) -> LabAction:
        """Run the commands of measures that already passed the plan checks."""
        steps: list[Step] = []
        undo: list[Step] = []
        for measure in measures:
            step = parse_measure_command(measure.command_template, measure.target_node)
            back = parse_measure_command(measure.rollback_command, measure.target_node)
            if step is None or back is None:
                raise bad_request("Эту меру выполняют только вручную", field="target_ids")
            steps.append(step)
            undo.insert(0, back)
        with self._lock:
            return self._start(
                "measure",
                "; ".join(m.title for m in measures),
                [m.id for m in measures],
                steps,
                undo,
            )

    def apply_weakness(self, name: str) -> LabAction:
        weakness = WEAKNESSES.get(name)
        if weakness is None:
            raise bad_request("Такой готовой слабости нет", field="target_ids")
        with self._lock:
            if any(
                r.view.kind == "weakness" and r.view.can_undo and r.view.target_ids == [name]
                for r in self._all().values()
            ):
                raise conflict("Эта слабость уже внесена. Сначала уберите её")
            return self._start(
                "weakness", weakness.title, [name], _fresh(weakness.apply), _fresh(weakness.undo)
            )

    def plant_decoy(self, node_id: str) -> LabAction:
        """Put a key that opens nothing where an intruder would look for one."""
        if node_id not in self._nodes:
            raise bad_request("Указанный узел отсутствует в инвентаре стенда", field="target_ids")
        with self._lock:
            return self._start(
                "decoy",
                f"Положить ключ-приманку на узел {node_id}",
                [node_id],
                [Step(node_id=node_id, tool="remediate", args=["plant-decoy"])],
                [Step(node_id=node_id, tool="remediate", args=["remove-decoy"])],
            )

    def find(self, action_id: str) -> LabAction | None:
        with self._lock:
            record = self._all().get(action_id)
            return record.view if record is not None else None

    def busy(self) -> bool:
        """True while a command is on its way to the nodes."""
        with self._lock:
            return self._active() is not None

    def undo(self, action_id: str) -> LabAction:
        with self._lock:
            record = self._all().get(action_id)
            if record is None:
                raise not_found("Действие не найдено")
            if not record.view.can_undo:
                raise conflict("Это действие уже отменено или отменять нечего")
            return self._start(
                "undo",
                f"Отмена: {record.view.title}",
                [action_id],
                _fresh(record.undo_steps),
                [],
                undoes_id=action_id,
            )

    def restore(self, decoy_node_ids: Sequence[str] = ()) -> LabAction:
        """Remove every weakness and decoy, roll back every measure, wherever it was started."""
        with self._lock:
            weaknesses = [s for w in WEAKNESSES.values() for s in _fresh(w.undo, stage=0)]
            rollbacks: list[Step] = []
            own = [
                r
                for r in sorted(self._all().values(), key=lambda r: r.view.created_at, reverse=True)
                if r.view.kind in ("measure", "decoy") and r.view.can_undo
            ]
            for record in own:
                rollbacks += _fresh(record.undo_steps, stage=1)
            rollbacks += [
                Step(node_id=node_id, tool="remediate", args=["remove-decoy"], stage=1)
                for node_id in decoy_node_ids
            ]
            for measure in self._catalog.measures:
                if parse_measure_command(measure.command_template, measure.target_node) is None:
                    continue
                back = parse_measure_command(measure.rollback_command, measure.target_node)
                if back is not None:
                    rollbacks.append(back.model_copy(update={"stage": 1}))
            unique: dict[tuple[str, ...], Step] = {}
            for step in weaknesses + rollbacks:
                unique.setdefault((step.node_id, step.tool, *step.args), step)
            return self._start(
                "restore", "Вернуть стенд в исходное состояние", [], list(unique.values()), []
            )

    # -------------------------------------------------------------- node side

    def take_tasks(self, node_id: str) -> list[AgentTask]:
        """Commands of the current stage for this node; each one is handed out once."""
        if not self.enabled or node_id not in self._nodes:
            return []
        with self._lock:
            record = self._active()
            if record is None:
                return []
            mine = [
                s
                for s in self._current_steps(record)
                if s.node_id == node_id and s.status == "waiting"
            ]
            if not mine:
                return []
            for step in mine:
                step.status = "sent"
            self._save(record)
            left = (record.stage_started_at + STAGE_TIMEOUT - utc_now()).total_seconds()
            expires = round(max(0.0, left - START_MARGIN_SEC), 1)
            return [
                AgentTask(id=s.id, tool=s.tool, args=s.args, expires_in_sec=expires) for s in mine
            ]

    def accept_result(self, result: AgentTaskResult) -> bool:
        """Record what a node answered; a late or foreign answer is ignored."""
        with self._lock:
            record = self._active()
            step = (
                next((s for s in record.steps if s.id == result.task_id), None) if record else None
            )
            if (
                record is None
                or step is None
                or step.node_id != result.node_id
                or step.status != "sent"
            ):
                return False
            step.status = "done" if result.ok else "failed"
            if result.ok and not self._pass_output(record, step, result.output):
                step.status = "failed"
            self._advance(record, step, result.output)
            return True

    @staticmethod
    def _pass_output(record: ActionRecord, step: Step, output: str) -> bool:
        """Give the public key printed by one node to the step that waits for it."""
        waiting = [
            s for s in record.steps if s.stage == step.stage + 1 and _PREVIOUS_OUTPUT in s.args
        ]
        if not waiting:
            return True
        if _PUBLIC_KEY.fullmatch(output.strip()) is None:
            return False
        for later in waiting:
            at = later.args.index(_PREVIOUS_OUTPUT)
            later.args[at : at + 1] = output.strip().split(" ")
        return True

    def _advance(self, record: ActionRecord, step: Step, output: str) -> None:
        same_stage = [s for s in record.steps if s.stage == step.stage]
        if any(s.status in ("waiting", "sent") for s in same_stage):
            self._save(record)
            return
        failed = sorted({s.node_id for s in same_stage if s.status == "failed"})
        if failed:
            reason = _safe_output(output) if step.status == "failed" else ""
            message = f"Команда не выполнена на узле {', '.join(failed)}"
            self._finish(record, "failed", f"{message}: {reason}" if reason else message)
        elif any(s.status == "waiting" for s in record.steps):
            record.stage_started_at = utc_now()
            self._save(record)
        else:
            self._finish(record, "done", "Команды выполнены")


__all__ = ["WEAKNESSES", "ActionService", "parse_measure_command"]
