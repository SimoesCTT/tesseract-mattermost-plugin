package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type sqlFinding struct {
	Severity string
	Code     string
	Message  string
}

type sqlRule struct {
	severity, code, message string
	re                      *regexp.Regexp
}

func rule(sev, code, msg, pattern string) sqlRule {
	return sqlRule{sev, code, msg, regexp.MustCompile(`(?i)` + pattern)}
}

var sqlRules = []sqlRule{
	rule("critical", "TS001", "UNION SELECT — classic data-extraction injection.", `\bunion\s+(all\s+)?select\b`),
	rule("critical", "TS002", "Stacked query with destructive statement.", `;\s*(drop|delete|update|insert|truncate|alter)\b`),
	rule("critical", "TS003", "xp_cmdshell — OS command execution via SQL Server.", `\bxp_cmdshell\b`),
	rule("critical", "TS004", "INTO OUTFILE/DUMPFILE — file write via SQL.", `\binto\s+(outfile|dumpfile)\b`),
	rule("high", "TS010", "Tautology (OR 1=1 style) — authentication/logic bypass probe.", `\b(or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+['"]?`),
	rule("high", "TS011", "information_schema access — schema enumeration.", `\binformation_schema\b`),
	rule("high", "TS012", "Time-delay function — blind injection probe.", `\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b`),
	rule("high", "TS013", "LOAD_FILE — file read via SQL.", `\bload_file\s*\(`),
	rule("high", "TS014", "Error-based extraction function.", `\b(extractvalue|updatexml)\s*\(`),
	rule("medium", "TS020", "Comment truncation after a quote (-- or #).", `['"]\s*(--|#)`),
	rule("medium", "TS021", "Boolean-blind probe shape (AND SUBSTRING/ASCII comparison).", `\band\s+(substring|substr|ascii|ord|length)\s*\(`),
	rule("medium", "TS022", "Hex literal, often used to smuggle strings past filters.", `\b0x[0-9a-f]{4,}\b`),
	rule("medium", "TS023", "CHAR() string construction, often used to evade keyword filters.", `\bchar\s*\(\s*\d+\s*(,\s*\d+\s*)+\)`),
	rule("low", "TS030", "SQL comment sequence present.", `(/\*|\*/|--\s)`),
	rule("low", "TS031", "CAST/CONVERT present; benign alone, common in extraction payloads.", `\b(cast|convert)\s*\(`),
}

// decodeLayers URL-decodes repeatedly (max 3) and reports how many layers
// actually changed the text, so double-encoding is visible.
func decodeLayers(s string) (string, int) {
	layers := 0
	for i := 0; i < 3; i++ {
		d, err := url.QueryUnescape(s)
		if err != nil || d == s {
			break
		}
		s = d
		layers++
	}
	return s, layers
}

// analyzeSQL is pure offline pattern analysis. It never fetches anything.
func analyzeSQL(input string) []sqlFinding {
	decoded, layers := decodeLayers(input)
	// Normalise /**/ comment-as-space and collapse whitespace for matching.
	norm := regexp.MustCompile(`/\*.*?\*/`).ReplaceAllString(decoded, " ")
	norm = strings.Join(strings.Fields(norm), " ")
	var out []sqlFinding
	if layers >= 2 {
		out = append(out, sqlFinding{"medium", "TS040",
			fmt.Sprintf("Input was URL-encoded %d times; double-encoding is a filter-evasion signal.", layers)})
	}
	for _, r := range sqlRules {
		if r.re.MatchString(norm) {
			out = append(out, sqlFinding{r.severity, r.code, r.message})
		}
	}
	if strings.Count(norm, "'")%2 == 1 {
		out = append(out, sqlFinding{"low", "TS050", "Odd number of single quotes; the fragment may break out of a string literal."})
	}
	return out
}

func sqlVerdict(findings []sqlFinding) string {
	worst := ""
	for _, f := range findings {
		if f.Severity == "critical" {
			return "looks like an injection payload"
		}
		if f.Severity == "high" {
			worst = "suspicious — likely injection syntax"
		} else if worst == "" {
			worst = "some injection-adjacent patterns"
		}
	}
	if worst == "" {
		return "no injection patterns found"
	}
	return worst
}

func formatSQLReport(findings []sqlFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#### Tesseract analysis — %s\n", sqlVerdict(findings))
	if len(findings) == 0 {
		b.WriteString("No known injection patterns in the pasted text.\n")
	}
	icons := map[string]string{"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}
	for _, f := range findings {
		fmt.Fprintf(&b, "- %s **%s** `%s`: %s\n", icons[f.Severity], f.Severity, f.Code, f.Message)
	}
	b.WriteString("\n_Offline pattern triage only; nothing was fetched or executed. Parameterised queries are the fix._")
	return b.String()
}
