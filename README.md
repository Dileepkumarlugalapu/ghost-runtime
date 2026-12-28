# GHOST Runtime — The Black-Box Flight Recorder for AI Agents

> **Other agents tell you *"Done!"* — GHOST hands you a cryptographic receipt.**

**`ghost-runtime`** is an open-core, local-first flight recorder for AI agents. Wrap *any* CLI agent (Claude Code, Codex, Gemini CLI, scripts) with:

- **Durable E-STOP** (refuses execution until explicitly cleared with `CLEAR-ESTOP`)
- **Explicit approval gate** before running commands
- **Pre/post SHA-256 directory diff** (`created`, `modified`, `deleted` + hashes)
- **Hash-chained, Ed25519-signed Evidence Passport** (keys stay local, mode `0600`, TOFU-pinned)
- **Fail-closed 11-action plan gate & prompt-injection scanner**
- **0-key local control-room UI** (`ghost serve`) with live Prompt-Injection Showdown & Tamper 1-Byte demo

Live interactive showcase: **https://dileepkumarlugalapu.github.io/ghost-runtime/**

## 60-Second Quickstart (0 API Keys)

```bash
pip install git+https://github.com/Dileepkumarlugalapu/ghost-runtime.git
# or locally:
# pip install -e '.[dev]'

# 1. Run the 0-key Prompt-Injection Showdown + Tamper 1-Byte proof
ghost demo

# 2. Wrap ANY AI agent CLI and emit a signed Ed25519 receipt
ghost wrap --approve --receipt receipt.json -- claude "fix the failing test"
ghost verify receipt.json

# 3. Launch the 0-key dark control-room web UI
ghost serve --port 8799
```

## Commands

| Command | Purpose |
|---|---|
| `ghost demo` | Runs prompt-injection refusal + 1-byte tamper proof against a real Ed25519 ledger |
| `ghost wrap [--approve\|--read-only] [--receipt path] -- <cmd>` | Wraps any command with E-STOP, approval, SHA-256 diff, and signed receipt |
| `ghost verify <receipt.json \| state-dir>` | Independently verifies receipt Ed25519 signature or Passport chain |
| `ghost injection-demo [--text ...]` | Tests untrusted text against prompt-injection rules and `parse_action_plan()` |
| `ghost tamper-demo` | Flips 1 byte in an in-memory copy and proves chain + signature break |
| `ghost estop [status\|trip\|clear --confirm CLEAR-ESTOP]` | Durable emergency kill switch |
| `ghost serve [--port 8799]` | Starts the local 0-key control-room UI |

## Honest Non-Claims

- **Open-core scope:** This repository is the standalone, MIT-licensed flight-recorder core (`cryptography` only, zero cloud dependencies). Desktop screen vision, macOS voice output, phone companion QR pairing, Seatbelt-sandboxed self-adapters, and domain verticals live in the companion full GHOST runtime (`sovra`).
- **Threat model:** Evidence Passports are locally TOFU-pinned Ed25519 chains — tamper-evident against post-hoc edits, not third-party notarization or defense against a compromised host root.
- **No OS sandboxing in `ghost wrap`:** `ghost wrap` records, gates, and hashes what the wrapped CLI does; it does not containerize the wrapped process itself.

## License

MIT — see [`LICENSE`](LICENSE). Security policy: [`SECURITY.md`](SECURITY.md). Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md).
