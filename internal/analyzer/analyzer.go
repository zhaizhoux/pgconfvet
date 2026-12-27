package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings and scores across all scanned PostgreSQL configs.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []FileScore `json:"scores"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsPGConfigFile reports whether path looks like postgresql.conf or pg_hba.conf.
func IsPGConfigFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return base == "postgresql.conf" || base == "postgresql.auto.conf" || base == "pg_hba.conf" ||
		strings.HasSuffix(base, ".pg.conf") || strings.Contains(base, "pg_hba")
}

// AnalyzePaths walks files and directories recursively and audits PostgreSQL configs.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsPGConfigFile(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
		res.Scores = append(res.Scores, sub.Scores...)
	}
	sortFindings(res.Findings)
	return res, nil
}

var (
	pgKVRe       = regexp.MustCompile(`^\s*([a-zA-Z0-9_.-]+)\s*=\s*(.+)$`)
	weakCipherRe = regexp.MustCompile(`(?i)\b(RC4|MD5|3DES|DES|NULL|EXPORT|aNULL|eNULL)\b`)
	ignoreFileRe = regexp.MustCompile(`(?i)#\s*pgconfvet:ignore-file\s+([A-Z0-9,*_\s-]+)`)
	ignoreLineRe = regexp.MustCompile(`(?i)#\s*pgconfvet:ignore\s+([A-Z0-9,*_\s-]+)`)
)

// AnalyzeContent detects whether content is pg_hba.conf or postgresql.conf and runs applicable rules.
func AnalyzeContent(file, content string, opts Options) Result {
	fileIg, lineIg := parseIgnores(content)

	var findings []Finding
	emit := func(ruleID string, line int, msg string) {
		if opts.Ignore[ruleID] || fileIg[ruleID] || fileIg["*"] {
			return
		}
		if li := lineIg[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := lineIg[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     file,
			Line:     line,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	if isHBAContent(file, content) {
		analyzeHBA(content, emit)
	} else {
		analyzePostgresqlConf(content, emit)
	}

	sortFindings(findings)
	score := computeScore(file, findings)
	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores:       []FileScore{score},
	}
}

func isHBAContent(file, content string) bool {
	if strings.Contains(strings.ToLower(filepath.Base(file)), "hba") {
		return true
	}
	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(stripPGComment(raw))
		if t == "" {
			continue
		}
		f := strings.Fields(t)
		if len(f) >= 4 {
			k := strings.ToLower(f[0])
			if k == "local" || k == "host" || k == "hostssl" || k == "hostnossl" || k == "hostgssenc" || k == "hostnogssenc" {
				return true
			}
		}
		if strings.Contains(t, "=") {
			return false
		}
	}
	return false
}

func analyzeHBA(content string, emit func(string, int, string)) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		lineNo := i + 1
		clean := strings.TrimSpace(stripPGComment(raw))
		if clean == "" {
			continue
		}
		fields := strings.Fields(clean)
		if len(fields) < 4 {
			continue
		}
		connType := strings.ToLower(fields[0])
		db := strings.ToLower(fields[1])
		user := strings.ToLower(fields[2])

		var addr, method string
		if connType == "local" {
			method = strings.ToLower(fields[3])
		} else {
			if len(fields) < 5 {
				continue
			}
			addr = strings.ToLower(fields[3])
			// Support optional IP + netmask (6 columns)
			if len(fields) >= 6 && isIPv4Mask(fields[4]) {
				method = strings.ToLower(fields[5])
			} else {
				method = strings.ToLower(fields[4])
			}
		}

		if method == "reject" {
			continue
		}

		// PG001: trust authentication
		if method == "trust" {
			emit("PG001", lineNo, fmt.Sprintf("`pg_hba.conf` grants passwordless `trust` auth for %s (%s/%s)", connType, db, user))
		}

		// PG002: plaintext password or legacy md5
		if method == "password" || method == "md5" {
			emit("PG002", lineNo, fmt.Sprintf("`pg_hba.conf` uses weak %q authentication instead of `scram-sha-256`", method))
		}

		// PG003: non-SSL remote host rule
		if (connType == "host" || connType == "hostnossl") && !isLoopbackAddr(addr) {
			emit("PG003", lineNo, fmt.Sprintf("`pg_hba.conf` permits non-TLS %q connections from %q (use `hostssl`)", connType, addr))
		}

		// PG011: wildcard CIDR exposing all databases or postgres superuser
		if (addr == "0.0.0.0/0" || addr == "::/0" || addr == "all") && (db == "all" || user == "all" || user == "postgres") {
			emit("PG011", lineNo, fmt.Sprintf("`pg_hba.conf` exposes db=%q user=%q to broad address %q", db, user, addr))
		}
	}
}

func analyzePostgresqlConf(content string, emit func(string, int, string)) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	vals := make(map[string]string)
	valLines := make(map[string]int)

	for i, raw := range lines {
		lineNo := i + 1
		clean := strings.TrimSpace(stripPGComment(raw))
		if clean == "" {
			continue
		}
		m := pgKVRe.FindStringSubmatch(clean)
		if m == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(m[1]))
		val := strings.Trim(strings.TrimSpace(m[2]), `"'`)
		vals[key] = val
		valLines[key] = lineNo
	}

	lineOf := func(k string) int {
		if l, ok := valLines[k]; ok {
			return l
		}
		return 1
	}

	// PG004: SSL disabled or wildcard listen_addresses without ssl = on
	sslVal := strings.ToLower(vals["ssl"])
	if sslVal == "off" || sslVal == "false" || sslVal == "0" {
		emit("PG004", lineOf("ssl"), "`ssl = off` disables TLS encryption for client connections")
	} else if vals["listen_addresses"] == "*" && sslVal != "on" && sslVal != "true" {
		emit("PG004", lineOf("listen_addresses"), "`listen_addresses = '*'` configured without enabling `ssl = on`")
	}

	// PG005: Durability disabled
	for _, dk := range []string{"fsync", "full_page_writes", "synchronous_commit"} {
		if v := strings.ToLower(vals[dk]); v == "off" || v == "false" {
			emit("PG005", lineOf(dk), fmt.Sprintf("`%s = %s` risks data corruption or committed transaction loss on crash", dk, v))
		}
	}

	// PG006: Weak SSL min protocol or ciphers
	if minVer := strings.ToUpper(vals["ssl_min_protocol_version"]); minVer != "" {
		if minVer == "TLSV1" || minVer == "TLSV1.0" || minVer == "TLSV1.1" || minVer == "SSLV3" {
			emit("PG006", lineOf("ssl_min_protocol_version"), fmt.Sprintf("Weak `ssl_min_protocol_version = %q` (require TLSv1.2+)", vals["ssl_min_protocol_version"]))
		}
	}
	if ciphers := vals["ssl_ciphers"]; ciphers != "" {
		if hasWeakCipher(ciphers) {
			emit("PG006", lineOf("ssl_ciphers"), fmt.Sprintf("Weak TLS cipher enabled in `ssl_ciphers = %q`", ciphers))
		}
	}

	// PG007: password_encryption = md5
	if pe := strings.ToLower(vals["password_encryption"]); pe == "md5" || pe == "off" {
		emit("PG007", lineOf("password_encryption"), fmt.Sprintf("`password_encryption = %q` should be upgraded to `scram-sha-256`", vals["password_encryption"]))
	}

	// PG008: log_connections / log_disconnections
	if !isOn(vals["log_connections"]) {
		emit("PG008", lineOf("log_connections"), "`log_connections` is disabled or omitted in `postgresql.conf`")
	}
	if !isOn(vals["log_disconnections"]) {
		emit("PG008", lineOf("log_disconnections"), "`log_disconnections` is disabled or omitted in `postgresql.conf`")
	}

	// PG009: log_statement
	if ls := strings.ToLower(vals["log_statement"]); ls == "" || ls == "none" {
		emit("PG009", lineOf("log_statement"), "`log_statement` is set to `'none'` or omitted (recommend `'ddl'` or `'mod'`)")
	}

	// PG010: statement_timeout and idle_in_transaction_session_timeout
	if isZeroOrUnset(vals["statement_timeout"]) {
		emit("PG010", lineOf("statement_timeout"), "`statement_timeout` is disabled (`0`) or omitted")
	}
	if isZeroOrUnset(vals["idle_in_transaction_session_timeout"]) {
		emit("PG010", lineOf("idle_in_transaction_session_timeout"), "`idle_in_transaction_session_timeout` is disabled (`0`) or omitted")
	}

	// PG012: slow query logging & logging_collector
	if v := strings.TrimSpace(vals["log_min_duration_statement"]); v == "" || v == "-1" {
		emit("PG012", lineOf("log_min_duration_statement"), "`log_min_duration_statement` is disabled (`-1`) or omitted")
	}
	if v := strings.ToLower(vals["logging_collector"]); v == "off" || v == "false" {
		emit("PG012", lineOf("logging_collector"), "`logging_collector = off` disables stderr log capture")
	}

	// PG013: superuser_reserved_connections
	if v := strings.TrimSpace(vals["superuser_reserved_connections"]); v == "" || v == "0" {
		emit("PG013", lineOf("superuser_reserved_connections"), "`superuser_reserved_connections` is 0 or omitted")
	}

	// PG014: row_security = off or sparse log_line_prefix
	if v := strings.ToLower(vals["row_security"]); v == "off" || v == "false" {
		emit("PG014", lineOf("row_security"), "`row_security = off` disables Row Level Security enforcement")
	}
	if prefix, ok := vals["log_line_prefix"]; !ok || (!strings.Contains(prefix, "%m") && !strings.Contains(prefix, "%t")) || !strings.Contains(prefix, "%u") {
		emit("PG014", lineOf("log_line_prefix"), "`log_line_prefix` omits timestamp (`%m`) or user (`%u`) audit tokens")
	}
}

func isOn(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	return low == "on" || low == "true" || low == "yes" || low == "1"
}

func isZeroOrUnset(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "" || s == "0" || s == "0ms" || s == "0s" {
		return true
	}
	if n, err := strconv.Atoi(s); err == nil && n <= 0 {
		return true
	}
	return false
}

func isLoopbackAddr(addr string) bool {
	return addr == "127.0.0.1/32" || addr == "::1/128" || addr == "localhost"
}

func isIPv4Mask(s string) bool {
	return strings.Count(s, ".") == 3
}

func hasWeakCipher(ciphers string) bool {
	for _, tok := range strings.Split(ciphers, ":") {
		t := strings.TrimSpace(tok)
		if t == "" || strings.HasPrefix(t, "!") || strings.HasPrefix(t, "-") {
			continue
		}
		if weakCipherRe.MatchString(t) {
			return true
		}
	}
	return false
}

func stripPGComment(s string) string {
	inQuote := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			inQuote = !inQuote
		}
		if s[i] == '#' && !inQuote {
			return s[:i]
		}
	}
	return s
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lineNo := i + 1
		if m := ignoreFileRe.FindStringSubmatch(l); m != nil {
			for _, id := range splitRuleIDs(m[1]) {
				fileIg[id] = true
			}
		} else if m := ignoreLineRe.FindStringSubmatch(l); m != nil {
			if lineIg[lineNo] == nil {
				lineIg[lineNo] = make(map[string]bool)
			}
			for _, id := range splitRuleIDs(m[1]) {
				lineIg[lineNo][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func splitRuleIDs(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		p := strings.ToUpper(strings.TrimSpace(part))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func computeScore(file string, findings []Finding) FileScore {
	score := 100
	seen := make(map[string]int)
	for _, f := range findings {
		seen[f.RuleID]++
		if seen[f.RuleID] > 2 {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			score -= 20
		case SeverityHigh:
			score -= 10
		case SeverityMedium:
			score -= 5
		case SeverityLow:
			score -= 2
		}
	}
	if score < 0 {
		score = 0
	}
	grade := "HARDENED"
	switch {
	case score < 40:
		grade = "CRITICAL"
	case score < 70:
		grade = "WEAK"
	case score < 90:
		grade = "MODERATE"
	}
	return FileScore{
		File:     file,
		Score:    score,
		Grade:    grade,
		Findings: len(findings),
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri := SeverityRank(findings[i].Severity)
		rj := SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
