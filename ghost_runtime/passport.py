"""SHA-256 hash-chained Evidence Passport with real Ed25519 signatures.

Keys are generated locally (mode 0600) and TOFU-pinned per state directory.
Tampering with a single byte breaks both the hash chain and the Ed25519 signature.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS = "0" * 64


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_digest(body: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


def verify_chain(entries: list[dict[str, Any]]) -> bool:
    if not isinstance(entries, list):
        return False
    prev = GENESIS
    for idx, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            return False
        if entry.get("seq") != idx or entry.get("prev") != prev:
            return False
        digest = entry.get("digest")
        if not isinstance(digest, str) or len(digest) != 64:
            return False
        body = {k: v for k, v in entry.items() if k != "digest"}
        if entry_digest(body) != digest:
            return False
        prev = digest
    return True


class PassportError(RuntimeError):
    """Raised when the Evidence Passport ledger is corrupt or unreadable."""


class Signer:
    """Workspace-local Ed25519 signer (private key mode 0600, TOFU trust pin)."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.key_path = self.state_dir / "passport_ed25519.key"
        self.trust_path = self.state_dir / "passport_trust.json"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._private_key = self._load_or_create_key()
        self._public_bytes = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_key_hex = self._public_bytes.hex()
        self.kid = hashlib.sha256(self._public_bytes).hexdigest()[:16]
        self._pin_trust()

    def _load_or_create_key(self) -> Ed25519PrivateKey:
        if self.key_path.is_file():
            raw = self.key_path.read_bytes()
            key = serialization.load_pem_private_key(raw, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise PassportError("existing key is not Ed25519")
            return key
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(str(self.key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, pem)
        finally:
            os.close(fd)
        return key

    def _load_trust(self) -> dict[str, str]:
        if not self.trust_path.exists():
            return {}
        try:
            data = json.loads(self.trust_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PassportError(f"trust store corrupt: {exc}") from exc
        if not isinstance(data, dict):
            raise PassportError("trust store must be a JSON object")
        return {str(k): str(v) for k, v in data.items()}

    def _pin_trust(self) -> None:
        pinned = self._load_trust()
        existing = pinned.get(self.kid)
        if existing is not None and existing != self.public_key_hex:
            raise PassportError(f"key id {self.kid} conflicts with pinned public key")
        if existing is None:
            pinned[self.kid] = self.public_key_hex
            tmp = self.trust_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(pinned, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, self.trust_path)

    def sign_payload(self, payload: dict[str, Any]) -> str:
        sig = self._private_key.sign(canonical_bytes(payload))
        return base64.b64encode(sig).decode("ascii")

    def verify_payload(self, payload: dict[str, Any], signature_b64: str) -> bool:
        return verify_ed25519(self.public_key_hex, payload, signature_b64)


def verify_ed25519(public_key_hex: str, payload: dict[str, Any], signature_b64: str) -> bool:
    try:
        pub_raw = bytes.fromhex(public_key_hex)
        if len(pub_raw) != 32:
            return False
        pub = Ed25519PublicKey.from_public_bytes(pub_raw)
        sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        pub.verify(sig, canonical_bytes(payload))
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def verify_snapshot(snap: dict[str, Any], *, pinned: dict[str, str] | None = None) -> bool:
    if not isinstance(snap, dict):
        return False
    entries = snap.get("entries")
    if not isinstance(entries, list) or not verify_chain(entries):
        return False
    pub_hex = snap.get("public_key")
    kid = snap.get("kid")
    sig = snap.get("signature")
    if not all(isinstance(x, str) and x for x in (pub_hex, kid, sig)):
        return False
    if pinned is not None and pinned.get(kid) != pub_hex:
        return False
    expected_kid = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16]
    if expected_kid != kid:
        return False
    head = entries[-1]["digest"] if entries else GENESIS
    anchor = snap.get("anchor")
    if not isinstance(anchor, dict) or anchor.get("head_digest") != head or anchor.get("count") != len(entries):
        return False
    return verify_ed25519(pub_hex, anchor, sig)


class Passport:
    """Append-only JSONL Evidence Passport ledger."""

    def __init__(self, state_dir: Path, *, signer: Signer | None = None) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.path = self.state_dir / "passport.jsonl"
        self.signer = signer or Signer(self.state_dir)
        self._lock = threading.RLock()

    def _read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries: list[dict[str, Any]] = []
        for idx, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise PassportError(f"corrupt JSON at line {idx}: {exc.msg}") from exc
            if not isinstance(row, dict):
                raise PassportError(f"line {idx} is not a JSON object")
            entries.append(row)
        return entries

    def entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._read()

    def append(self, stage: str, source: str, status: str, detail: str) -> dict[str, Any]:
        with self._lock:
            rows = self._read()
            if not verify_chain(rows):
                raise PassportError("passport chain is broken; refusing to append")
            prev = rows[-1]["digest"] if rows else GENESIS
            body = {
                "seq": len(rows) + 1,
                "ts": datetime.now(UTC).isoformat(),
                "stage": str(stage)[:64],
                "source": str(source)[:64],
                "status": str(status)[:64],
                "detail": str(detail)[:1000],
                "prev": prev,
            }
            entry = {**body, "digest": entry_digest(body)}
            self.state_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                data = canonical_bytes(entry) + b"\n"
                written = 0
                while written < len(data):
                    written += os.write(fd, data[written:])
            finally:
                os.close(fd)
            return entry

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            try:
                rows = self._read()
                err = None
            except PassportError as exc:
                return {"entries": [], "count": 0, "valid": False, "sig_valid": False, "verified": False, "error": str(exc)}
            valid = verify_chain(rows)
            head = rows[-1]["digest"] if rows else GENESIS
            anchor = {"head_digest": head, "count": len(rows), "kid": self.signer.kid}
            sig = self.signer.sign_payload(anchor)
            snap = {
                "entries": rows,
                "count": len(rows),
                "head_digest": head,
                "anchor": anchor,
                "public_key": self.signer.public_key_hex,
                "kid": self.signer.kid,
                "signature": sig,
                "valid": valid,
                "error": err,
            }
            pinned = self.signer._load_trust()
            snap["sig_valid"] = verify_snapshot(snap, pinned=pinned)
            snap["verified"] = bool(valid and snap["sig_valid"])
            return snap


__all__ = [
    "GENESIS",
    "Passport",
    "PassportError",
    "Signer",
    "canonical_bytes",
    "entry_digest",
    "verify_chain",
    "verify_ed25519",
    "verify_snapshot",
]
