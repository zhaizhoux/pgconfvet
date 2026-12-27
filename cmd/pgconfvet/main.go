package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/pgconfvet/internal/analyzer"
	"github.com/zhaizhoux/pgconfvet/internal/report"
)

var version = "0.1.0"

const demoPGConf = `listen_addresses = '*'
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

const demoPGHBA = `host    all             postgres        0.0.0.0/0               trust
host    appdb           appuser         0.0.0.0/0               md5
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pgconfvet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on severity >= threshold: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. PG013,PG014)")
	demo := fs.Bool("demo", false, "Run against built-in insecure postgresql.conf and pg_hba.conf")
	listRules := fs.Bool("list-rules", false, "List all built-in rules and exit")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: pgconfvet [flags] [file_or_dir ...]\n\n")
		fmt.Fprintf(stderr, "Audit PostgreSQL postgresql.conf & pg_hba.conf for auth, TLS, durability & timeout risks.\n")
		fmt.Fprintf(stderr, "Pass '-' to read a PostgreSQL config from stdin.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "pgconfvet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			fmt.Fprintf(stdout, "%-6s %-8s %-13s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, r.Title)
		}
		return 0
	}

	opts := analyzer.Options{Ignore: parseIgnoreList(*ignore)}

	var (
		res analyzer.Result
		err error
	)

	if *demo {
		r1 := analyzer.AnalyzeContent("demo/postgresql.conf", demoPGConf, opts)
		r2 := analyzer.AnalyzeContent("demo/pg_hba.conf", demoPGHBA, opts)
		res = analyzer.Result{
			FilesScanned: r1.FilesScanned + r2.FilesScanned,
			Findings:     append(r1.Findings, r2.Findings...),
			Scores:       append(r1.Scores, r2.Scores...),
		}
	} else {
		targets := fs.Args()
		if len(targets) == 0 {
			targets = []string{"."}
		}
		if len(targets) == 1 && targets[0] == "-" {
			data, readErr := io.ReadAll(stdin)
			if readErr != nil {
				fmt.Fprintf(stderr, "pgconfvet: failed to read stdin: %v\n", readErr)
				return 2
			}
			res = analyzer.AnalyzeContent("stdin/postgresql.conf", string(data), opts)
		} else {
			res, err = analyzer.AnalyzePaths(targets, opts)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "pgconfvet: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "pgconfvet: unsupported format %q (use table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "pgconfvet: failed to write output: %v\n", err)
		return 2
	}

	sev := parseSeverity(*failOn)
	if sev == "invalid" {
		fmt.Fprintf(stderr, "pgconfvet: invalid -fail-on value %q (use critical, high, medium, low, none)\n", *failOn)
		return 2
	}
	if sev != "" && res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseIgnoreList(raw string) map[string]bool {
	m := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			m[id] = true
		}
	}
	return m
}

func parseSeverity(raw string) analyzer.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "":
		return ""
	case "critical":
		return analyzer.SeverityCritical
	case "high":
		return analyzer.SeverityHigh
	case "medium":
		return analyzer.SeverityMedium
	case "low":
		return analyzer.SeverityLow
	default:
		return "invalid"
	}
}
