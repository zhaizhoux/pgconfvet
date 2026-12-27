package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLIDemoListRulesAndSARIF(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"-list-rules"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("-list-rules failed with %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "PG001") || !strings.Contains(out.String(), "PG014") {
		t.Fatalf("missing rules in output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"-demo", "-fail-on", "high"}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for -demo, got %d", code)
	}
	if !strings.Contains(out.String(), "hardening score") || !strings.Contains(out.String(), "PG001") || !strings.Contains(out.String(), "PG004") {
		t.Fatalf("unexpected demo output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"-demo", "-format", "sarif", "-fail-on", "none"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 with -fail-on none, got %d: %s", code, errBuf.String())
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"-format", "json", "-fail-on", "none", "-"}, strings.NewReader(demoPGConf), &out, &errBuf)
	if code != 0 {
		t.Fatalf("stdin run failed with %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "stdin/postgresql.conf") {
		t.Fatalf("unexpected stdin output:\n%s", out.String())
	}
}
