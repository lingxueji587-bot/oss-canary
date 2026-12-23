# oss-canary (한국어)

[![ci](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**SilverFox / ValleyRAT** 의 객체 스토리지 전달 체인용 지표, 액세스 로그 스캔, 소형 HTTP 카나리아(허니팟).

로더는 설정(`f.dat`)에 4개의 OSS 객체 URL을 저장하고 `OneDrive` 사용자 에이전트로 `/gp.dat`, `/f.dat`,
`/drops.jpg`, `/ooo.jpg`, `/t2t.jpg`, `/t3t.jpg`, `/ff4.jpg`, `/tad` 를 요청한다. 이 패키지는 이런
트래픽을 식별하고 카나리아도 같은 트래픽을 재현한다.

## 내용

| 경로 | 설명 |
|---|---|
| `oss_canary/indicators.py` | 접미사 목록, UA 힌트, `match_suffix`, `is_silverfox_ua`, `classify_request` |
| `oss_canary/scan.py` | nginx/Apache combined 로그와 JSONL 파싱, 일치 요청 표시 및 요약 |
| `oss_canary/canary.py` | `CanaryServer` —— SilverFox 객체 접미사에 무해한 본문을 응답하고 모든 요청 기록 |
| `oss_canary/cli.py` | `serve`, `scan`, `suffixes`, `check` |
| `tests/` | 단위 테스트 10개(지표, 로그 스캔, 카나리아 서버, CLI) |

## 빠른 시작

```bash
pip install .
oss-canary serve --host 127.0.0.1 --port 8080 --log canary_hits.jsonl
```

의심스러운 호스트의 로더(또는 샌드박스 테스트)를 `http://<canary>:8080` 으로 향하게 하면, 위 접미사에
대한 요청이 JSONL 로 기록된다:

```json
{"ts": 1798000000.0, "client": "10.10.10.2", "method": "GET", "path": "/gp.dat", "user_agent": "Microsoft OneDrive", "status": 200}
```

기존 액세스 로그 스캔:

```bash
oss-canary scan access.log --min-level medium
oss-canary scan access.log --json > findings.json
```

단일 요청 판정: `oss-canary check /gp.dat --ua "Microsoft OneDrive"`.

## 판정 등급

| 등급 | 조건 |
|---|---|
| high | SilverFox 접미사 + OneDrive / GetData UA |
| medium | SilverFox 접미사만, 또는 UA만 일치 |
| none | 둘 다 불일치 |

## 범위

방어 전용. 카나리아 본문은 무해한 문자열(`oss-canary: this host is not a SilverFox distribution point.`)
이며 페이로드, SilverFox 샘플, 피해 IP 데이터를 포함하지 않는다. 직접 클라이언트를 연결하지 않는 한
외부 네트워크 통신은 없다.

## 테스트

```bash
python -m unittest discover -s tests -v
```

## 라이선스

Apache-2.0 — [LICENSE](LICENSE).
