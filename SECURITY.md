# Security Policy

Report vulnerabilities privately before opening a public issue.

## Design Boundaries

- **Keys stay local:** Ed25519 signing keys are generated locally with mode `0600` and TOFU-pinned per state directory.
- **Fail closed:** Broken hash chains, invalid signatures, malformed JSON plans, and corrupt `ESTOP.json` markers all fail closed.
- **Threat model:** Evidence Passports prove tamper-evidence against post-hoc edits outside a trusted host root. A host-root attacker with write access to both the ledger and private key is out of scope.
- **No silent authority:** `ghost wrap` refuses execution when `ESTOP` is active or when approval is missing in non-interactive mode.
