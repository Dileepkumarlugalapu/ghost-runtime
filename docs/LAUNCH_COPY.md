# GHOST Runtime — Launch Copy & Video Scripts

## 1. Show HN Draft

**Title:** `Show HN: GHOST Runtime – A local black-box flight recorder for AI agents`

**Body:**

> Every coding/computer-use agent ends by saying *"Done!"* — even when it modified the wrong file, swallowed a prompt injection, or skipped a check.
>
> I built **GHOST Runtime** (`ghost-runtime`, MIT, Python 3.12 + `cryptography` only, zero cloud calls) as a local flight recorder you can wrap around *any* CLI agent:
>
> - `ghost wrap --approve --receipt receipt.json -- claude "fix the failing test"` snapshots the directory before/after (SHA-256 per file), enforces a durable E-STOP kill switch, requires explicit approval, and outputs an Ed25519-signed receipt (`ghost verify receipt.json`).
> - `ghost demo` runs a 0-key prompt-injection showdown (`parse_action_plan()` refuses raw shell calls) and a 1-byte tamper proof against a real hash-chained Ed25519 ledger.
> - `ghost serve` opens a local dark control-room UI for interactive demos.
>
> Live interactive site (real Web Crypto SHA-256 tamper demo): https://dileepkumarlugalapu.github.io/ghost-runtime/
>
> Honest boundaries:
> - Keys are TOFU-pinned locally (mode `0600`) — tamper-evident proof, not third-party notarization or protection against a compromised host root.
> - `ghost wrap` gates, records, and hashes file changes; it does not containerize/sandbox the wrapped process itself.
> - Companion desktop vision/voice/phone QR features live in my private full runtime while this open-core repo stays dependency-light.
>
> Would love feedback on what receipts, hooks, or agent wrappers (Claude Code / Codex / Gemini CLI / MCP) would make this most useful in daily workflows.

---

## 2. X / LinkedIn Thread

1. Every AI agent tells you *"Done!"* — even when it hallucinated or got prompt-injected.
   So I open-sourced **GHOST Runtime**: a local black-box flight recorder for AI agents.
   Wrap *any* agent → get a SHA-256 diff + Ed25519 receipt + kill switch.
2. What you can try in 60 seconds (0 API keys):
   - `ghost demo` → blocks a hidden `rm -rf` injection + flips 1 byte to break the Ed25519 chain
   - `ghost wrap --approve --receipt out.json -- <your-agent>` → signed file diff
   - `ghost verify out.json` → offline proof
3. Live interactive SHA-256 tamper demo + repo:
   https://dileepkumarlugalapu.github.io/ghost-runtime/
   https://github.com/Dileepkumarlugalapu/ghost-runtime

---

## 3. Three 30-Second Vertical Video Scripts

1. **Prompt-Injection Showdown (0–30s)**
   - 0–5s: Open `ghost serve` (`0-KEY LOCAL MODE`). Text: *"My agent just read a poisoned invoice."*
   - 5–18s: Click **Run Injection Showdown** → red card flashes `PLAN_ACTION_REFUSED`, `files written: 0`, `passport #1`.
   - 18–30s: Show the site link + repo: *"Models get tricked. Schemas don't."*
2. **Tamper 1 Byte (0–30s)**
   - 0–5s: Show green `VERIFIED ✓` receipt on the showcase site.
   - 5–15s: Click **Mutate 1 byte** → instant red `TAMPERED ✗`, SHA-256 flips completely.
   - 15–30s: Run `ghost verify bad.json` in terminal (exit `1`). *"Don't trust agent logs. Verify them."*
3. **Wrap Any Agent (0–30s)**
   - 0–8s: Terminal: `ghost wrap --approve --receipt r.json -- <agent>`.
   - 8–20s: Show exact `created` / `modified` SHA-256 diff + `ghost verify r.json` returning `ok: true`.
   - 20–30s: Trip E-STOP, run again → refused cleanly. *"One kill switch for every agent."*
