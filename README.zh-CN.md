# oss-canary（简体中文）

[![ci](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/oss-canary/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

面向 **SilverFox / ValleyRAT** 对象存储投递链的指标、访问日志扫描与小型 HTTP 金丝雀（蜜罐）。

加载器在其配置（`f.dat`）中保存四个 OSS 对象 URL，并以 `OneDrive` 用户代理请求 `/gp.dat`、`/f.dat`、
`/drops.jpg`、`/ooo.jpg`、`/t2t.jpg`、`/t3t.jpg`、`/ff4.jpg` 和 `/tad`。本包识别的正是这类流量，
金丝雀复现的也是这类流量。

## 内容

| 路径 | 说明 |
|---|---|
| `oss_canary/indicators.py` | 后缀列表、UA 特征、`match_suffix`、`is_silverfox_ua`、`classify_request` |
| `oss_canary/scan.py` | 解析 nginx/Apache combined 日志与 JSONL，标出匹配请求并汇总 |
| `oss_canary/canary.py` | `CanaryServer` —— 对银狐对象后缀返回无害内容，并记录所有请求 |
| `oss_canary/cli.py` | `serve`、`scan`、`suffixes`、`check` |
| `tests/` | 10 个单元测试（指标、日志扫描、金丝雀服务器、CLI） |

## 快速开始

```bash
pip install .
oss-canary serve --host 127.0.0.1 --port 8080 --log canary_hits.jsonl
```

把怀疑中招主机上的加载器（或沙箱测试）指向 `http://<canary>:8080`。命中上述任一后缀都会写入 JSONL：

```json
{"ts": 1798000000.0, "client": "10.10.10.2", "method": "GET", "path": "/gp.dat", "user_agent": "Microsoft OneDrive", "status": 200}
```

扫描已有访问日志：

```bash
oss-canary scan access.log --min-level medium
oss-canary scan access.log --json > findings.json
```

单条请求分类：`oss-canary check /gp.dat --ua "Microsoft OneDrive"`。

## 判定等级

| 等级 | 条件 |
|---|---|
| high | 命中银狐后缀且 UA 为 OneDrive / GetData |
| medium | 仅命中银狐后缀，或 UA 命中但路径不匹配 |
| none | 都不匹配 |

## 范围

仅用于防御：金丝雀响应体是无害文本（`oss-canary: this host is not a SilverFox distribution point.`），
不含载荷、不含银狐样本、不含受害 IP 数据。除你主动让客户端访问外，不会产生外部网络连接。

## 测试

```bash
python -m unittest discover -s tests -v
```

## 许可证

Apache-2.0 — [LICENSE](LICENSE)。
