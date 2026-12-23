# oss-canary（日本語）

[![ci](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**SilverFox / ValleyRAT** のオブジェクトストレージ配信チェーン向けの指標、アクセスログスキャン、小さな
HTTP カナリア（ハニーポット）。

ローダーは設定（`f.dat`）に 4 つの OSS オブジェクト URL を保持し、`OneDrive` ユーザーエージェントで
`/gp.dat`、`/f.dat`、`/drops.jpg`、`/ooo.jpg`、`/t2t.jpg`、`/t3t.jpg`、`/ff4.jpg`、`/tad` を取得する。
本パッケージはこのトラフィックを識別し、カナリアもこのトラフィックを再現する。

## 内容

| パス | 説明 |
|---|---|
| `oss_canary/indicators.py` | サフィックス一覧、UA ヒント、`match_suffix`、`is_silverfox_ua`、`classify_request` |
| `oss_canary/scan.py` | nginx/Apache combined ログと JSONL を解析し、該当リクエストを抽出・集計 |
| `oss_canary/canary.py` | `CanaryServer` —— SilverFox オブジェクトのサフィックスに無害な本文を返し、全リクエストを記録 |
| `oss_canary/cli.py` | `serve`、`scan`、`suffixes`、`check` |
| `tests/` | ユニットテスト 10 件（指標、ログスキャン、カナリア、CLI） |

## クイックスタート

```bash
pip install .
oss-canary serve --host 127.0.0.1 --port 8080 --log canary_hits.jsonl
```

疑わしいホストのローダー（またはサンドボックスのテスト）を `http://<canary>:8080` に向ける。対象
サフィックスへのアクセスは JSONL に記録される:

```json
{"ts": 1798000000.0, "client": "10.10.10.2", "method": "GET", "path": "/gp.dat", "user_agent": "Microsoft OneDrive", "status": 200}
```

既存のアクセスログをスキャンする:

```bash
oss-canary scan access.log --min-level medium
oss-canary scan access.log --json > findings.json
```

単一リクエストの判定: `oss-canary check /gp.dat --ua "Microsoft OneDrive"`。

## 判定レベル

| レベル | 条件 |
|---|---|
| high | SilverFox サフィックス + OneDrive / GetData の UA |
| medium | SilverFox サフィックスのみ、または UA のみ一致 |
| none | どちらも不一致 |

## 範囲

防御専用。カナリアの本文は無害な文字列（`oss-canary: this host is not a SilverFox distribution point.`）
で、ペイロードも SilverFox のバイナリも被害 IP データも含まない。自分でクライアントを向けない限り、
外部へのネットワーク通信は発生しない。

## テスト

```bash
python -m unittest discover -s tests -v
```

## ライセンス

Apache-2.0 — [LICENSE](LICENSE)。
