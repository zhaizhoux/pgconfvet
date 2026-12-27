# pgconfvet

Fast, zero-dependency **PostgreSQL (`postgresql.conf` & `pg_hba.conf`)** CIS-benchmark security, authentication, TLS, durability, and timeout linter — built in pure Go 1.22+ with a 0–100 hardening score and Table / JSON / SARIF 2.1.0 output.

## Why pgconfvet?

- **Audits both `postgresql.conf` and `pg_hba.conf` automatically**: Single static Go binary using only the standard library — zero database connections or PostgreSQL packages required.
- **14 high-signal PostgreSQL rules (`PG001`–`PG014`)**: Catches passwordless `trust` auth, plaintext `password` & legacy `md5` rules in `pg_hba.conf`, non-SSL `host` rules on remote CIDRs, `ssl = off` / wildcard `listen_addresses = '*'` without TLS, data-loss settings (`fsync = off`, `full_page_writes = off`, `synchronous_commit = off`), weak `ssl_min_protocol_version` / `ssl_ciphers`, `password_encryption = md5`, missing `log_connections`/`log_disconnections`/`log_statement`, unbounded `statement_timeout` & `idle_in_transaction_session_timeout`, `0.0.0.0/0` exposure to `all`/`postgres`, disabled slow-query logging, zero `superuser_reserved_connections`, and `row_security = off`.
- **0–100 Hardening Score & GitHub Code Scanning SARIF 2.1.0**: Supports `--fail-on`, inline `# pgconfvet:ignore` suppressions, and stdin (`-`).
- **One-command demo**: Run `pgconfvet --demo` to audit both `postgresql.conf` and `pg_hba.conf` immediately.

## Quick Start

```bash
go install github.com/zhaizhoux/pgconfvet/cmd/pgconfvet@latest

# Try immediately with built-in insecure postgresql.conf + pg_hba.conf demo
pgconfvet --demo

# Audit a PostgreSQL config directory recursively
pgconfvet /etc/postgresql/16/main

# Emit SARIF 2.1.0 for GitHub Code Scanning
pgconfvet --format sarif --fail-on high ./postgres/ > pgconfvet.sarif

# Pipe a config file from stdin
cat pg_hba.conf | pgconfvet -
```

## Sample Output (`pgconfvet --demo --fail-on none`)

```text
PGSQL demo/postgresql.conf — hardening score 0/100 [CRITICAL] (16 issue(s))
PGSQL demo/pg_hba.conf — hardening score 15/100 [CRITICAL] (5 issue(s))

CRITICAL PG004  demo/postgresql.conf:2  `ssl = off` disables TLS encryption for client connections
         fix: Enable `ssl = on` with valid certificates and restrict `listen_addresses` to required interfaces.
CRITICAL PG005  demo/postgresql.conf:6  `fsync = off` risks data corruption or committed transaction loss on crash
         fix: Keep `fsync = on`, `full_page_writes = on`, and `synchronous_commit = on` in production.
CRITICAL PG005  demo/postgresql.conf:7  `synchronous_commit = off` risks data corruption or committed transaction loss on crash
         fix: Keep `fsync = on`, `full_page_writes = on`, and `synchronous_commit = on` in production.
HIGH     PG008  demo/postgresql.conf:1  `log_disconnections` is disabled or omitted in `postgresql.conf`
         fix: Set `log_connections = on` and `log_disconnections = on` in `postgresql.conf`.
HIGH     PG006  demo/postgresql.conf:3  Weak `ssl_min_protocol_version = "TLSv1"` (require TLSv1.2+)
         fix: Set `ssl_min_protocol_version = 'TLSv1.2'` (or `'TLSv1.3'`) and restrict `ssl_ciphers` to strong AEAD suites.
HIGH     PG006  demo/postgresql.conf:4  Weak TLS cipher enabled in `ssl_ciphers = "RC4:MD5:HIGH"`
         fix: Set `ssl_min_protocol_version = 'TLSv1.2'` (or `'TLSv1.3'`) and restrict `ssl_ciphers` to strong AEAD suites.
HIGH     PG007  demo/postgresql.conf:5  `password_encryption = "md5"` should be upgraded to `scram-sha-256`
         fix: Set `password_encryption = 'scram-sha-256'` in `postgresql.conf`.
HIGH     PG008  demo/postgresql.conf:9  `log_connections` is disabled or omitted in `postgresql.conf`
         fix: Set `log_connections = on` and `log_disconnections = on` in `postgresql.conf`.
HIGH     PG009  demo/postgresql.conf:10  `log_statement` is set to `'none'` or omitted (recommend `'ddl'` or `'mod'`)
         fix: Set `log_statement = 'ddl'` (or `'mod'`) in `postgresql.conf`.
HIGH     PG010  demo/postgresql.conf:12  `statement_timeout` is disabled (`0`) or omitted
         fix: Configure sensible defaults such as `statement_timeout = '30s'` and `idle_in_transaction_session_timeout = '60s'`.
HIGH     PG010  demo/postgresql.conf:13  `idle_in_transaction_session_timeout` is disabled (`0`) or omitted
         fix: Configure sensible defaults such as `statement_timeout = '30s'` and `idle_in_transaction_session_timeout = '60s'`.
MEDIUM   PG012  demo/postgresql.conf:8  `logging_collector = off` disables stderr log capture
         fix: Set `logging_collector = on` and `log_min_duration_statement = '1000'` (1s) in `postgresql.conf`.
MEDIUM   PG012  demo/postgresql.conf:11  `log_min_duration_statement` is disabled (`-1`) or omitted
         fix: Set `logging_collector = on` and `log_min_duration_statement = '1000'` (1s) in `postgresql.conf`.
MEDIUM   PG013  demo/postgresql.conf:14  `superuser_reserved_connections` is 0 or omitted
         fix: Set `superuser_reserved_connections = 3` (or higher) in `postgresql.conf`.
LOW      PG014  demo/postgresql.conf:1  `log_line_prefix` omits timestamp (`%m`) or user (`%u`) audit tokens
         fix: Keep `row_security = on` and set `log_line_prefix = '%m [%p] %q%u@%d '`.
LOW      PG014  demo/postgresql.conf:15  `row_security = off` disables Row Level Security enforcement
         fix: Keep `row_security = on` and set `log_line_prefix = '%m [%p] %q%u@%d '`.
CRITICAL PG001  demo/pg_hba.conf:1  `pg_hba.conf` grants passwordless `trust` auth for host (all/postgres)
         fix: Replace `trust` with `scram-sha-256`, `peer` (for local sockets), or `cert`.
CRITICAL PG003  demo/pg_hba.conf:1  `pg_hba.conf` permits non-TLS "host" connections from "0.0.0.0/0" (use `hostssl`)
         fix: Replace `host` with `hostssl` (and explicitly `reject` non-SSL remote connections).
CRITICAL PG002  demo/pg_hba.conf:2  `pg_hba.conf` uses weak "md5" authentication instead of `scram-sha-256`
         fix: Upgrade `pg_hba.conf` auth methods to `scram-sha-256` (or `cert` for mTLS).
CRITICAL PG003  demo/pg_hba.conf:2  `pg_hba.conf` permits non-TLS "host" connections from "0.0.0.0/0" (use `hostssl`)
         fix: Replace `host` with `hostssl` (and explicitly `reject` non-SSL remote connections).
MEDIUM   PG011  demo/pg_hba.conf:1  `pg_hba.conf` exposes db="all" user="postgres" to broad address "0.0.0.0/0"
         fix: Restrict `pg_hba.conf` rules to specific application CIDRs, named databases, and non-superuser roles.

Summary: 2 file(s) scanned, 21 issue(s) (critical=7 high=8 medium=4 low=2)
```

## Built-in Rules (14)

| ID | Severity | Category | CWE | Summary |
|---|---|---|---|---|
| `PG001` | CRITICAL | auth | CWE-306 | `pg_hba.conf` allows passwordless `trust` authentication |
| `PG002` | CRITICAL | auth | CWE-287 | `pg_hba.conf` uses plaintext `password` or legacy `md5` auth |
| `PG003` | CRITICAL | tls | CWE-319 | `pg_hba.conf` uses non-TLS `host` or `hostnossl` for remote clients |
| `PG004` | CRITICAL | tls | CWE-319 | `ssl = off` or `listen_addresses = '*'` without `ssl = on` |
| `PG005` | CRITICAL | durability | — | Data-loss setting (`fsync = off`, `full_page_writes = off`, `synchronous_commit = off`) |
| `PG006` | HIGH | tls | CWE-327 | Weak `ssl_min_protocol_version` (< TLSv1.2) or legacy `ssl_ciphers` |
| `PG007` | HIGH | auth | CWE-916 | `password_encryption = md5` instead of `scram-sha-256` |
| `PG008` | HIGH | logging | CWE-778 | `log_connections` or `log_disconnections` disabled or omitted |
| `PG009` | HIGH | logging | CWE-778 | `log_statement = 'none'` or omitted (DDL unaudited) |
| `PG010` | HIGH | dos | CWE-400 | `statement_timeout` or `idle_in_transaction_session_timeout` disabled/omitted |
| `PG011` | MEDIUM | access | CWE-284 | `pg_hba.conf` exposes `all` DBs or `postgres` superuser to `0.0.0.0/0` / `::/0` |
| `PG012` | MEDIUM | observability | — | `log_min_duration_statement = -1` or `logging_collector = off` |
| `PG013` | MEDIUM | availability | — | `superuser_reserved_connections` set to `0` or omitted |
| `PG014` | LOW | hygiene | — | `row_security = off` or sparse `log_line_prefix` |

## License

[MIT](LICENSE) — see [中文文档](README_CN.md).
