# AGENTS.md

**CozPy** is the Python implementation of the
[Coz](https://github.com/Cyphrme/Coz) cryptographic JSON messaging
specification. The Go implementation, Cyphrme/Coz, is the canonical source,
and CozPy must behave the same way. Any divergence is noted in its docstring
and in the README.

## Layout
- `coz.py`: the whole library.
- `test_coz.py`: tests, run with `python3 -m unittest`.
- `test/vectors.json`: an identical copy of Coz's `test/vectors.json`. Never
  edit it here; copy it from Coz.

## Conventions
- Python 3.10+, stdlib plus pyca/cryptography only. Never hand-roll crypto.
- Install and test docs must work without pip.
- Commit messages start with a label: `fix:`, `feat:`, `refactor:`, `test:`,
  `doc:`, `perf:`, `build:`. Use `spec:` for normative spec changes.
- Every function has a docstring of the form "name verbs ...", saying what it
  does and, if not obvious, why. Keep short comments for non-obvious idioms.
- Keep tests compact: table driven, nothing that repeats an unchanged path.
- Wrap Markdown at 80 columns.
- Error messages match Go's wording where Python allows.

## Security
This is a cryptographic library. Python gives no constant-time guarantees.
ECDSA signatures must be low-S. Never commit private keys that protect
anything real.
