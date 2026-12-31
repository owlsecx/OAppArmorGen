package main

import (
	"fmt"
	"html"
	"strings"
)

// ---------------------------------------------------------------------------
// HTML report
// ---------------------------------------------------------------------------

// HTML renders the report as one self-contained page.
func (r *Report) HTML() string {
	e := func(s string) string { return html.EscapeString(stripANSI(s)) }
	var tiles [][3]string
	if r.Grade != "" {
		tiles = append(tiles, [3]string{"Grade", e(r.Grade), ""})
	}
	if len(r.Findings) > 0 {
		counts := severityCounts(r.Findings)
		for _, s := range []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo} {
			tiles = append(tiles, [3]string{e(s[:1] + strings.ToLower(s[1:])), fmt.Sprint(counts[s]), "findings"})
		}
	}
	body := ""
	if len(tiles) > 0 {
		body = htmlTiles(tiles)
	}
	if len(r.Metrics) > 0 {
		var rows [][]string
		for _, m := range r.Metrics {
			rows = append(rows, []string{e(m.Name), e(m.Value)})
		}
		body += "<h2>Results</h2>" + htmlTable([]string{"Metric", "Value"}, rows, false)
	}
	if len(r.Findings) > 0 {
		body += "<h2>Findings</h2>" + htmlSearch("Filter by severity, name, text…")
	}
	for _, f := range r.Findings {
		body += `<details class="find"><summary>` + htmlChip(strings.ToLower(f.Severity), e(f.Severity)) + " " + e(f.Title)
		if f.Subject != "" {
			body += " — " + e(f.Subject)
		}
		body += "</summary>"
		for _, p := range [][2]string{{"", f.Description}, {"Evidence: ", f.Evidence}, {"Fix: ", f.Remediation},
			{"", strings.Join(append(append([]string{}, f.ATTCK...), f.CWE, f.Reference), " ")}} {
			if strings.TrimSpace(p[1]) != "" {
				body += "<p><b>" + p[0] + "</b>" + e(strings.TrimSpace(p[1])) + "</p>"
			}
		}
		body += "</details>\n"
	}
	if len(r.Headers) > 0 && len(r.Rows) > 0 {
		var heads []string
		for _, h := range r.Headers {
			heads = append(heads, e(h))
		}
		var rows [][]string
		for _, row := range r.Rows {
			var cells []string
			for _, c := range row {
				cells = append(cells, e(c))
			}
			rows = append(rows, cells)
		}
		body += "<h2>Details</h2>" + htmlTable(heads, rows, len(rows) > 15)
	}
	if strings.TrimSpace(r.Body) != "" {
		body += "<h2>Output</h2><pre>" + e(strings.TrimRight(r.Body, "\n")) + "</pre>"
	}
	meta := [][2]string{{"Operation", r.Test}, {"Generated", r.Timestamp}}
	if r.Target != "" {
		meta = append(meta, [2]string{"Target", r.Target})
	}
	return htmlPage(appName, appVersion, appAuthor+" · "+appWebsite, r.Test, meta, body, strings.Join(r.Notes, "; "))
}
