# Contributing to `ghost-runtime`

PRs and issues are welcome!

## Run Tests

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
python -m compileall -q ghost_runtime
pytest -q
```

## Guidelines

- Keep the core minimal and dependency-light (`cryptography>=42` only).
- Never add telemetry, cloud calls, or fake verification states.
- Add regression tests for every behavior or security fix.
