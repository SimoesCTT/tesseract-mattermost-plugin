package main

import "testing"

func sqlCodes(findings []sqlFinding) map[string]bool {
	m := map[string]bool{}
	for _, f := range findings {
		m[f.Code] = true
	}
	return m
}

func TestUnionSelect(t *testing.T) {
	got := sqlCodes(analyzeSQL("id=1 UNION SELECT username, password FROM users-- "))
	if !got["TS001"] {
		t.Errorf("missing TS001: %v", got)
	}
}

func TestTautologyAndDelay(t *testing.T) {
	got := sqlCodes(analyzeSQL("' OR '1'='1"))
	if !got["TS010"] {
		t.Errorf("missing TS010: %v", got)
	}
	got = sqlCodes(analyzeSQL("1; SELECT SLEEP(5)"))
	if !got["TS012"] {
		t.Errorf("missing TS012: %v", got)
	}
}

func TestDoubleEncoding(t *testing.T) {
	// %2527 = double-encoded quote, %2520OR...
	got := sqlCodes(analyzeSQL("id=%2527%2520OR%25201%253D1"))
	if !got["TS040"] {
		t.Errorf("missing TS040 double-encoding: %v", got)
	}
	if !got["TS010"] {
		t.Errorf("decoded tautology not detected: %v", got)
	}
}

func TestBenignQuery(t *testing.T) {
	findings := analyzeSQL("SELECT id, name FROM products WHERE category = 'tools' ORDER BY name")
	for _, f := range findings {
		if f.Severity == "critical" || f.Severity == "high" {
			t.Errorf("benign query flagged %s %s", f.Severity, f.Code)
		}
	}
	if v := sqlVerdict(findings); v != "no injection patterns found" && len(findings) > 0 {
		t.Logf("verdict %q with findings %v", v, findings)
	}
}

func TestStackedDrop(t *testing.T) {
	got := sqlCodes(analyzeSQL("1; DROP TABLE users"))
	if !got["TS002"] {
		t.Errorf("missing TS002: %v", got)
	}
}
