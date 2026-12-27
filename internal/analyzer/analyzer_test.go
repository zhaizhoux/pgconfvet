package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

const hardenedPostgresqlConf = `
listen_addresses = '10.0.1.10'
ssl = on
ssl_min_protocol_version = 'TLSv1.2'
ssl_ciphers = 'HIGH:!aNULL:!MD5:!RC4:!3DES'
password_encryption = 'scram-sha-256'
fsync = on
full_page_writes = on
synchronous_commit = on
logging_collector = on
log_connections = on
log_disconnections = on
log_statement = 'ddl'
log_min_duration_statement = '1000'
log_line_prefix = '%m [%p] %q%u@%d '
statement_timeout = '30s'
idle_in_transaction_session_timeout = '60s'
superuser_reserved_connections = 3
row_security = on
`

const hardenedHBA = `
local   all             postgres                                peer
hostssl appdb           appuser         10.0.0.0/16             scram-sha-256
host    all             all             0.0.0.0/0               reject
`

const insecurePostgresqlConf = `
listen_addresses = '*'
ssl = off
ssl_min_protocol_version = 'TLSv1'
ssl_ciphers = 'RC4:MD5:HIGH'
password_encryption = 'md5'
fsync = off
synchronous_commit = off
logging_collector = off
log_connections = off
log_statement = 'none'
log_min_duration_statement = -1
statement_timeout = 0
idle_in_transaction_session_timeout = 0
superuser_reserved_connections = 0
row_security = off
`

const insecureHBA = `
host    all             postgres        0.0.0.0/0               trust
host    appdb           appuser         0.0.0.0/0               md5
`

func TestHardenedPGZeroFindings(t *testing.T) {
	r1 := AnalyzeContent("postgresql.conf", hardenedPostgresqlConf, Options{})
	for _, f := range r1.Findings {
		t.Errorf("unexpected postgresql.conf finding %s:%d %s", f.RuleID, f.Line, f.Message)
	}
	r2 := AnalyzeContent("pg_hba.conf", hardenedHBA, Options{})
	for _, f := range r2.Findings {
		t.Errorf("unexpected pg_hba.conf finding %s:%d %s", f.RuleID, f.Line, f.Message)
	}
	if r1.Scores[0].Score != 100 || r2.Scores[0].Score != 100 {
		t.Fatalf("expected 100/100 scores, got %+v %+v", r1.Scores, r2.Scores)
	}
}

func TestInsecurePGTriggersAll14Rules(t *testing.T) {
	r1 := AnalyzeContent("postgresql.conf", insecurePostgresqlConf, Options{})
	r2 := AnalyzeContent("pg_hba.conf", insecureHBA, Options{})
	hit := make(map[string]bool)
	for _, f := range append(r1.Findings, r2.Findings...) {
		hit[f.RuleID] = true
	}
	for _, r := range Rules {
		if !hit[r.ID] {
			t.Errorf("expected rule %s (%s) to trigger", r.ID, r.Name)
		}
	}
}

func TestInlineSuppressionAndDirWalk(t *testing.T) {
	dir := t.TempDir()
	hba := "# pgconfvet:ignore-file PG001,PG003,PG011\nhost all all 0.0.0.0/0 trust\n"
	if err := os.WriteFile(filepath.Join(dir, "pg_hba.conf"), []byte(hba), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths error: %v", err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 file & 0 findings, got %d files, %+v", res.FilesScanned, res.Findings)
	}
}
