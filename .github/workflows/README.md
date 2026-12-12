# Continuous integration

`ci.yml` runs on every pull request and on `main`:

| Job | What it proves |
|---|---|
| `test` × Python 3.9–3.12 | the package installs with `pip install -e ".[dev]"`, the 300+ offline tests pass, lint (`F,E9`) is clean, the CLI answers every subcommand, `redstrike doctor` runs, the self-scan of the package reports zero findings, and the demo report builds |
| `package` | a wheel is built, installed into a fresh virtualenv, executed, and inspected to confirm the playbooks and Jinja templates actually shipped inside it |

The second job exists because of a real bug this project hit: `redstrike/logic` was missing from
the explicit `packages` list, so `pip install redstrike` produced a tool whose `logic` command
crashed. A test that imports from the source tree cannot catch that; an install-from-wheel job can.

Notes for maintainers:

- **No test touches the internet.** Fixtures bind `127.0.0.1:0`; anything else is mocked. If a
  test needs the network it is a bug in the test.
- **Tor is never started in CI.** Code paths that require a running Tor daemon are tested through
  their parsers and unit surfaces (`tests/test_tor.py`).
- **The self-scan is a gate, not a report.** A finding there means the tool would flag its own
  repository, which is exactly the noise a client would see.
