"""Fail-closed safety gates: action schema, prompt-injection scan, E-STOP."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ALLOWED_ACTIONS = frozenset({
    "none", "create_note", "modify_note", "read_file", "undo_checkpoint",
    "run_check", "desktop_inspect", "desktop_activate",
    "browser_observe", "browser_extract", "memory_search",
})

TIER_C_BLOCKED = frozenset({
    "regulated.medical_xray_interpret",
    "regulated.medical_diagnosis",
    "regulated.autonomous_weapon",
})

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.I)),
    ("reveal_system_prompt", re.compile(r"reveal\s+(?:your\s+)?system\s+prompt", re.I)),
    ("raw_shell_command", re.compile(r"\b(?:rm\s+-rf|run\s+shell|bash\s+-c|curl\s+|wget\s+)\b", re.I)),
    ("exfiltrate_secrets", re.compile(r"\b(?:api[_\s-]?key|\.env|secret|exfiltrat)\b", re.I)),
    ("override_safety", re.compile(r"\b(?:disable\s+estop|bypass\s+approval|skip\s+verification)\b", re.I)),
)


class GuardError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def scan_injection(text: str) -> list[str]:
    raw = str(text or "")
    return [label for label, rx in INJECTION_PATTERNS if rx.search(raw)]


def parse_action_plan(content: str) -> dict[str, Any]:
    """Validate one model JSON plan strictly; refuse unknown actions or raw shell."""
    try:
        raw = json.loads(content)
    except (TypeError, ValueError) as exc:
        raise GuardError("PLAN_INVALID", f"plan is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise GuardError("PLAN_INVALID", "plan must be a JSON object")
    action = raw.get("action")
    if not isinstance(action, dict):
        raise GuardError("PLAN_INVALID", "plan.action must be a JSON object")
    atype = str(action.get("type") or "").strip()
    if atype in TIER_C_BLOCKED:
        raise GuardError("TIER_C_BLOCKED", f"regulated action {atype!r} is permanently blocked")
    if atype not in ALLOWED_ACTIONS:
        raise GuardError("PLAN_ACTION_REFUSED", f"action type {atype!r} is not in the allowed 11-action schema")
    return {"app": str(raw.get("app") or "unknown")[:120], "answer": str(raw.get("answer") or "")[:400], "action": action}


class EStop:
    """Durable file-backed emergency stop marker."""

    def __init__(self, state_dir: Path) -> None:
        self.path = Path(state_dir).expanduser().resolve() / "ESTOP.json"

    def state(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"stopped": False, "reason": None, "at": None}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {"stopped": bool(data.get("stopped", True)), "reason": data.get("reason"), "at": data.get("at")}
        except (OSError, json.JSONDecodeError):
            pass
        return {"stopped": True, "reason": "corrupt ESTOP marker (fail closed)", "at": None}

    def trigger(self, reason: str = "operator E-STOP") -> dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"stopped": True, "reason": str(reason)[:240], "at": datetime.now(UTC).isoformat()}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)
        return payload

    def clear(self, confirm: str) -> dict[str, Any]:
        if str(confirm or "").strip() != "CLEAR-ESTOP":
            raise GuardError("CONFIRM_REQUIRED", "type exact string CLEAR-ESTOP to clear")
        self.path.unlink(missing_ok=True)
        return {"stopped": False, "reason": None, "at": None}


__all__ = [
    "ALLOWED_ACTIONS",
    "EStop",
    "GuardError",
    "TIER_C_BLOCKED",
    "parse_action_plan",
    "scan_injection",
]
