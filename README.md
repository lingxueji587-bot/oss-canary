# oss-canary

[![ci](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Indicators, access-log scan and a small HTTP canary for the **SilverFox / ValleyRAT** object-storage
delivery chain.

The loader keeps four OSS object URLs in its config (`f.dat`) and fetches objects named `/gp.dat`, `/f.dat`,
`/drops.jpg`, `/ooo.jpg`, `/t2t.jpg`, `/t3t.jpg`, `/ff4.jpg` and `/tad` with an `OneDrive` user agent. That is
the traffic this package recognises, and the traffic the canary reproduces.

## Contents

| Path | Description |
|---|---|
| `oss_canary/indicators.py` | suffix list, UA hints, `match_suffix`, `is_silverfox_ua`, `classify_request` |
| `oss_canary/scan.py` | parse nginx/Apache combined logs and JSONL, flag matching requests, summarise |
| `oss_canary/canary.py` | `CanaryServer` — answers the SilverFox object suffixes with a harmless body, logs every request |
| `oss_canary/cli.py` | `serve`, `scan`, `suffixes`, `check` |
| `tests/` | 10 unit tests (indicators, log scan, canary server, CLI) |

## Quick start

```bash
pip install .
oss-canary serve --host 127.0.0.1 --port 8080 --log canary_hits.jsonl
```

Then point a suspected host's loader — or a sandbox test — at `http://<canary>:8080`. Any hit on one of the
observed suffixes is recorded as JSONL:

```json
{"ts": 1798000000.0, "client": "10.10.10.2", "method": "GET", "path": "/gp.dat", "user_agent": "Microsoft OneDrive", "status": 200}
```

Scan existing access logs:

```bash
oss-canary scan access.log --min-level medium
oss-canary scan access.log --json > findings.json
```

Classify one request: `oss-canary check /gp.dat --ua "Microsoft OneDrive"`.

## Detection levels

| Level | Condition |
|---|---|
| high | SilverFox suffix and OneDrive / GetData user-agent |
| medium | SilverFox suffix alone, or the UA on another path |
| none | neither |

## Scope

Defensive only: a harmless canary body (`oss-canary: this host is not a SilverFox distribution point.`), no
payloads, no SilverFox binaries, no victim IP data. No network egress beyond the local canary unless you point a
client at it yourself.

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

Apache-2.0 — [LICENSE](LICENSE).
