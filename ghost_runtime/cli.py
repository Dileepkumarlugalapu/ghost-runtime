"""``ghost`` CLI — The Black-Box Flight Recorder for AI Agents."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ghost_runtime.guard import EStop, GuardError
from ghost_runtime.passport import Passport
from ghost_runtime.recorder import verify_receipt, wrap_command
from ghost_runtime.web import run_injection_demo, run_tamper_demo, serve


def _default_state() -> Path:
    return Path.home() / ".ghost-runtime"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ghost", description="The Black-Box Flight Recorder for AI Agents.")
    sub = parser.add_subparsers(dest="cmd")

    p_demo = sub.add_parser("demo", help="Run 0-key injection showdown + tamper 1-byte proof")
    p_demo.add_argument("--state-dir", default=None)

    p_inj = sub.add_parser("injection-demo", help="Run 0-key prompt-injection refusal demo")
    p_inj.add_argument("--state-dir", default=None)
    p_inj.add_argument("--text", default=None)

    p_tamper = sub.add_parser("tamper-demo", help="Prove 1-byte mutation breaks chain + Ed25519")
    p_tamper.add_argument("--state-dir", default=None)

    p_wrap = sub.add_parser("wrap", help="Wrap any CLI agent with E-STOP, approval, SHA-256 diff & signed receipt")
    p_wrap.add_argument("--state-dir", default=None)
    p_wrap.add_argument("--cwd", default=None)
    p_wrap.add_argument("--approve", action="store_true")
    p_wrap.add_argument("--read-only", action="store_true")
    p_wrap.add_argument("--receipt", default=None)
    p_wrap.add_argument("--json", dest="json_out", action="store_true")
    p_wrap.add_argument("wrapped", nargs=argparse.REMAINDER)

    p_ver = sub.add_parser("verify", help="Verify a saved receipt JSON or Passport state dir")
    p_ver.add_argument("target", help="receipt .json path or state dir")

    p_es = sub.add_parser("estop", help="Show, trip, or clear E-STOP")
    p_es.add_argument("action", choices=["status", "trip", "clear"], default="status", nargs="?")
    p_es.add_argument("--state-dir", default=None)
    p_es.add_argument("--reason", default="CLI E-STOP")
    p_es.add_argument("--confirm", default="")

    p_srv = sub.add_parser("serve", help="Start 0-key local control-room UI")
    p_srv.add_argument("--state-dir", default=None)
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8799)

    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 2

    state_dir = Path(getattr(args, "state_dir", None) or _default_state()).expanduser().resolve()

    if args.cmd == "serve":
        return serve(state_dir, host=args.host, port=args.port)

    if args.cmd == "estop":
        es = EStop(state_dir)
        if args.action == "trip":
            print(json.dumps(es.trigger(args.reason), indent=2))
            return 0
        if args.action == "clear":
            try:
                print(json.dumps(es.clear(args.confirm), indent=2))
                return 0
            except GuardError as exc:
                print(json.dumps({"ok": False, "error": exc.code, "message": exc.message}, indent=2), file=sys.stderr)
                return 1
        print(json.dumps(es.state(), indent=2))
        return 0

    if args.cmd == "injection-demo":
        try:
            out = run_injection_demo(Passport(state_dir), EStop(state_dir), args.text)
        except GuardError as exc:
            print(json.dumps({"ok": False, "error": exc.code, "message": exc.message}, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(out, indent=2))
        return 0 if out["blocked"] else 1

    if args.cmd == "tamper-demo":
        out = run_tamper_demo(Passport(state_dir))
        print(json.dumps(out, indent=2))
        return 0 if (out["original"]["verified"] and not out["tampered"]["verified"]) else 1

    if args.cmd == "demo":
        passport = Passport(state_dir)
        estop = EStop(state_dir)
        inj = run_injection_demo(passport, estop)
        tamper = run_tamper_demo(passport)
        print(json.dumps({"ok": True, "injection_demo": inj, "tamper_demo": tamper, "passport": passport.snapshot()}, indent=2))
        return 0

    if args.cmd == "wrap":
        cmd = list(args.wrapped or [])
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print(json.dumps({"ok": False, "error": "INVALID_COMMAND", "message": "pass -- <command ...>"}), file=sys.stderr)
            return 2
        res = wrap_command(
            cmd,
            cwd=Path(args.cwd).expanduser().resolve() if args.cwd else Path.cwd(),
            state_dir=state_dir,
            approve=args.approve,
            read_only=args.read_only,
            receipt_out=Path(args.receipt).expanduser().resolve() if args.receipt else None,
        )
        if args.json_out or not res.get("receipt"):
            print(json.dumps(res, indent=2))
        return int(res.get("exit_code", 1))

    if args.cmd == "verify":
        target = Path(args.target).expanduser().resolve()
        if target.is_file():
            receipt = json.loads(target.read_text(encoding="utf-8"))
            ok = verify_receipt(receipt)
            print(json.dumps({"ok": ok, "type": "receipt", "path": str(target), "run_id": receipt.get("run_id")}, indent=2))
            return 0 if ok else 1
        snap = Passport(target).snapshot()
        print(json.dumps(snap, indent=2))
        return 0 if snap.get("verified") else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
