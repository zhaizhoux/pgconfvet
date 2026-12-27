# pgconfvet

零外部依赖的 **PostgreSQL（`postgresql.conf` & `pg_hba.conf`）** CIS 基准安全、鉴权、TLS、持久性与超时审计 CLI，纯 Go 1.22+ 标准库实现，内置 0–100 加固评分，支持 Table / JSON / SARIF 2.1.0 输出。

## 核心特性

- **双文件自动识别审计**：无需连接数据库，离线同时校验 `postgresql.conf` 与 `pg_hba.conf`。
- **14 条高信号规则（`PG001`–`PG014`）**：覆盖免密 `trust`、明文 `password`/弱 `md5`、非加密 `host`、`ssl = off`、导致数据丢失的 `fsync = off`、弱 TLS/密码套件、缺失连接与 DDL 审计日志、缺失查询/空闲事务超时、`0.0.0.0/0` 暴露 `postgres`、关闭慢查询日志与 `row_security = off`。
- **CI 原生与行内抑制**：支持 `--format sarif` 对接 GitHub Code Scanning、`--fail-on` 阻断门禁与 `# pgconfvet:ignore`。

## 快速开始

```bash
go install github.com/zhaizhoux/pgconfvet/cmd/pgconfvet@latest
pgconfvet --demo
pgconfvet --format sarif --fail-on high ./postgres/ > pgconfvet.sarif
```

## 开源协议

[MIT](LICENSE) — 完整规则表见 [README.md](README.md)。
