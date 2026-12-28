"""Black-Box Flight Recorder: wrap any AI agent CLI with SHA-256 diff + Ed25519 receipt."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ghost_runtime.guard import EStop
from ghost_runtime.passport import Passport, Signer, verify_ed25519

MAX_FILES = 2000
MAX_FILE_BYTES = 16 * 1024 * 1024
SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    ".ghost", "dist", "build",
})


def _sha256_file(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def snapshot_dir(root: Path, *, max_files: int = MAX_FILES) -> dict[str, Any]:
    base = Path(root).expanduser().resolve()
    files: dict[str, str] = {}
    truncated = False
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if len(files) >= max_files:
                truncated = True
                break
            fp = Path(dirpath) / name
            digest = _sha256_file(fp)
            if digest is not None:
                files[fp.relative_to(base).as_posix()] = digest
        if truncated:
            break
    return {"root": str(base), "files": files, "truncated": truncated}


def diff_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    bf = before.get("files") or {}
    af = after.get("files") or {}
    created = [{"path": k, "sha256": af[k]} for k in sorted(af) if k not in bf]
    deleted = [{"path": k, "sha256": bf[k]} for k in sorted(bf) if k not in af]
    modified = [
        {"path": k, "before_sha256": bf[k], "after_sha256": af[k]}
        for k in sorted(af)
        if k in bf and bf[k] != af[k]
    ]
    return {
        "created": created,
        "modified": modified,
        "deleted": deleted,
        "total_changes": len(created) + len(modified) + len(deleted),
        "truncated": bool(before.get("truncated") or after.get("truncated")),
    }


def _signable_body(receipt: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in receipt.items() if k not in ("signature", "receipt_path")}


def verify_receipt(receipt: dict[str, Any]) -> bool:
    pub = receipt.get("public_key")
    sig = receipt.get("signature")
    kid = receipt.get("kid")
    if not all(isinstance(x, str) and x for x in (pub, sig, kid)):
        return False
    expected_kid = hashlib.sha256(bytes.fromhex(pub)).hexdigest()[:16]
    if expected_kid != kid:
        return False
    return verify_ed25519(pub, _signable_body(receipt), sig)


def wrap_command(
    command: list[str],
    *,
    cwd: Path,
    state_dir: Path,
    approve: bool = False,
    read_only: bool = False,
    receipt_out: Path | None = None,
) -> dict[str, Any]:
    if not command or not all(isinstance(c, str) and c for c in command):
        return {"ok": False, "error": "INVALID_COMMAND", "exit_code": 2}
    cwd = Path(cwd).expanduser().resolve()
    state_dir = Path(state_dir).expanduser().resolve()
    estop = EStop(state_dir)
    if estop.state()["stopped"]:
        return {"ok": False, "error": "ESTOP", "message": "E-STOP is active; run refused", "exit_code": 2}
    if not read_only and not approve:
        if sys.stdin.isatty():
            sys.stderr.write(f"[ghost] Approve running {command!r} in {cwd}? [y/N]: ")
            sys.stderr.flush()
            if sys.stdin.readline().strip().lower() not in ("y", "yes"):
                return {"ok": False, "error": "APPROVAL_DENIED", "exit_code": 1}
        else:
            return {"ok": False, "error": "APPROVAL_REQUIRED", "message": "pass --approve or --read-only", "exit_code": 1}

    run_id = f"wrap-{secrets.token_hex(6)}"
    before = snapshot_dir(cwd)
    started_at = datetime.now(UTC).isoformat()
    t0 = time.monotonic()
    proc = subprocess.run(command, cwd=str(cwd), check=False)
    duration_ms = int((time.monotonic() - t0) * 1000)
    finished_at = datetime.now(UTC).isoformat()
    diff = diff_snapshots(before, snapshot_dir(cwd))

    signer = Signer(state_dir)
    passport = Passport(state_dir, signer=signer)
    entry = passport.append(
        "WRAP",
        "ghost-wrap",
        "OK" if proc.returncode == 0 else f"EXIT_{proc.returncode}",
        f"run={run_id} cmd={command[0]} rc={proc.returncode} ms={duration_ms} "
        f"created={len(diff['created'])} modified={len(diff['modified'])} deleted={len(diff['deleted'])}",
    )
    receipt: dict[str, Any] = {
        "schema": "ghost.receipt.v1",
        "run_id": run_id,
        "command": list(command),
        "cwd": str(cwd),
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_ms": duration_ms,
        "returncode": int(proc.returncode),
        "diff": diff,
        "passport_seq": entry["seq"],
        "passport_digest": entry["digest"],
        "public_key": signer.public_key_hex,
        "kid": signer.kid,
    }
    receipt["signature"] = signer.sign_payload(_signable_body(receipt))
    if receipt_out is not None:
        out_p = Path(receipt_out).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        receipt["receipt_path"] = str(out_p)
    return {"ok": proc.returncode == 0, "exit_code": int(proc.returncode), "receipt": receipt}


__all__ = ["diff_snapshots", "snapshot_dir", "verify_receipt", "wrap_command"]
