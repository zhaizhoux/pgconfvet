package analyzer

// Severity represents the impact level of a pgconfvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in PostgreSQL configuration security or reliability rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in postgresql.conf or pg_hba.conf.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore summarizes the 0-100 hardening score of a PostgreSQL config file.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"` // 0-100
	Grade    string `json:"grade"` // HARDENED, MODERATE, WEAK, CRITICAL
	Findings int    `json:"findings"`
}

// Rules is the canonical catalog of all 14 pgconfvet rules.
var Rules = []Rule{
	{
		ID:          "PG001",
		Name:        "hba-trust-authentication",
		Severity:    SeverityCritical,
		Category:    "auth",
		CWE:         "CWE-306",
		Title:       "`pg_hba.conf` allows passwordless `trust` authentication",
		Description: "The `trust` auth method lets anyone matching the client address connect as any PostgreSQL role without credentials.",
		Fix:         "Replace `trust` with `scram-sha-256`, `peer` (for local sockets), or `cert`.",
	},
	{
		ID:          "PG002",
		Name:        "hba-weak-password-or-md5-auth",
		Severity:    SeverityCritical,
		Category:    "auth",
		CWE:         "CWE-287",
		Title:       "`pg_hba.conf` uses plaintext `password` or legacy `md5` authentication",
		Description: "The `password` method transmits cleartext passwords and `md5` relies on weak unsalted/legacy hashing vulnerable to replay and offline cracking.",
		Fix:         "Upgrade `pg_hba.conf` auth methods to `scram-sha-256` (or `cert` for mTLS).",
	},
	{
		ID:          "PG003",
		Name:        "hba-non-ssl-network-host",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "`pg_hba.conf` uses non-TLS `host` or `hostnossl` rule for remote clients",
		Description: "Permitting non-TLS TCP connections exposes authentication handshakes and database queries to eavesdropping.",
		Fix:         "Replace `host` with `hostssl` (and explicitly `reject` non-SSL remote connections).",
	},
	{
		ID:          "PG004",
		Name:        "ssl-disabled-or-wildcard-listen",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "`ssl = off` or `listen_addresses = '*'` without `ssl = on` in `postgresql.conf`",
		Description: "Listening on all network interfaces without TLS exposes database traffic in cleartext across the network.",
		Fix:         "Enable `ssl = on` with valid certificates and restrict `listen_addresses` to required interfaces.",
	},
	{
		ID:          "PG005",
		Name:        "durability-disabled-data-loss",
		Severity:    SeverityCritical,
		Category:    "durability",
		Title:       "Data-loss setting enabled (`fsync = off`, `full_page_writes = off`, or `synchronous_commit = off`)",
		Description: "Disabling `fsync` or `full_page_writes` causes silent unrecoverable database corruption on host crash or power loss.",
		Fix:         "Keep `fsync = on`, `full_page_writes = on`, and `synchronous_commit = on` in production.",
	},
	{
		ID:          "PG006",
		Name:        "weak-ssl-protocol-or-ciphers",
		Severity:    SeverityHigh,
		Category:    "tls",
		CWE:         "CWE-327",
		Title:       "Weak `ssl_min_protocol_version` (< TLSv1.2) or legacy `ssl_ciphers`",
		Description: "Permitting TLS 1.0/1.1 or weak ciphers (`RC4`, `MD5`, `3DES`, `DES`, `NULL`) exposes database links to downgrade attacks.",
		Fix:         "Set `ssl_min_protocol_version = 'TLSv1.2'` (or `'TLSv1.3'`) and restrict `ssl_ciphers` to strong AEAD suites.",
	},
	{
		ID:          "PG007",
		Name:        "weak-password-encryption",
		Severity:    SeverityHigh,
		Category:    "auth",
		CWE:         "CWE-916",
		Title:       "`password_encryption = md5` configured instead of `scram-sha-256`",
		Description: "Storing new role passwords with MD5 prevents upgrading clients to SCRAM-SHA-256 and weakens credential resistance.",
		Fix:         "Set `password_encryption = 'scram-sha-256'` in `postgresql.conf`.",
	},
	{
		ID:          "PG008",
		Name:        "missing-connection-audit-logging",
		Severity:    SeverityHigh,
		Category:    "logging",
		CWE:         "CWE-778",
		Title:       "`log_connections` or `log_disconnections` disabled or omitted in `postgresql.conf`",
		Description: "CIS PostgreSQL Benchmark requires logging all client connections and disconnections for intrusion investigation.",
		Fix:         "Set `log_connections = on` and `log_disconnections = on` in `postgresql.conf`.",
	},
	{
		ID:          "PG009",
		Name:        "missing-ddl-statement-logging",
		Severity:    SeverityHigh,
		Category:    "logging",
		CWE:         "CWE-778",
		Title:       "`log_statement = 'none'` or omitted (DDL changes are unaudited)",
		Description: "Without `log_statement = 'ddl'` (or `'mod'`/`'all'`), schema changes, role grants, and privilege escalations leave no log trace.",
		Fix:         "Set `log_statement = 'ddl'` (or `'mod'`) in `postgresql.conf`.",
	},
	{
		ID:          "PG010",
		Name:        "missing-query-and-idle-timeouts",
		Severity:    SeverityHigh,
		Category:    "dos",
		CWE:         "CWE-400",
		Title:       "`statement_timeout` or `idle_in_transaction_session_timeout` disabled (`0`) or omitted",
		Description: "Unbounded queries and abandoned idle transactions hold locks indefinitely and trigger table bloat / connection pool exhaustion.",
		Fix:         "Configure sensible defaults such as `statement_timeout = '30s'` and `idle_in_transaction_session_timeout = '60s'`.",
	},
	{
		ID:          "PG011",
		Name:        "hba-overly-broad-cidr-or-superuser",
		Severity:    SeverityMedium,
		Category:    "access",
		CWE:         "CWE-284",
		Title:       "`pg_hba.conf` exposes `all` databases or `postgres` superuser to `0.0.0.0/0` or `::/0`",
		Description: "Allowing unrestricted internet CIDR access to all databases or the `postgres` superuser violates network least privilege.",
		Fix:         "Restrict `pg_hba.conf` rules to specific application CIDRs, named databases, and non-superuser roles.",
	},
	{
		ID:          "PG012",
		Name:        "slow-query-logging-disabled",
		Severity:    SeverityMedium,
		Category:    "observability",
		Title:       "`log_min_duration_statement` disabled (`-1`) or `logging_collector = off`",
		Description: "Disabling slow query logging hides runaway queries and index regressions until production degrades.",
		Fix:         "Set `logging_collector = on` and `log_min_duration_statement = '1000'` (1s) in `postgresql.conf`.",
	},
	{
		ID:          "PG013",
		Name:        "missing-superuser-reserved-connections",
		Severity:    SeverityMedium,
		Category:    "availability",
		Title:       "`superuser_reserved_connections` set to `0` or omitted",
		Description: "If `max_connections` is saturated by application traffic without reserved superuser slots, DBAs cannot log in to recover.",
		Fix:         "Set `superuser_reserved_connections = 3` (or higher) in `postgresql.conf`.",
	},
	{
		ID:          "PG014",
		Name:        "row-security-off-or-weak-log-prefix",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "`row_security = off` or `log_line_prefix` lacks timestamp/user/database tokens",
		Description: "Disabling `row_security` breaks RLS policies silently, and sparse `log_line_prefix` hinders log correlation.",
		Fix:         "Keep `row_security = on` and set `log_line_prefix = '%m [%p] %q%u@%d '`.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
