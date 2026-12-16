package metrics

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/enix/tsigoat/internal/backend/memory"
	"github.com/enix/tsigoat/internal/dnsserver"
)

// dashboardFile is the Grafana dashboard of the chart.
const dashboardFile = "../../chart/dashboards/tsigoat.json"

// targetLabels are the labels that the scrape adds: the job and the instance,
// and the namespace and the pod in Kubernetes.
var targetLabels = []string{"job", "instance", "namespace", "pod"}

var (
	// A metric and its matchers: name{label="value", ...}.
	selectorPattern = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]*)\{([^}]*)\}`)
	// A metric alone, without matchers.
	metricPattern  = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	matcherPattern = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|!=|=)`)
	// The labels of an aggregation or of a vector matching.
	groupingPattern = regexp.MustCompile(`\b(?:by|on|ignoring|without)\s*\(([^)]*)\)`)
	// label_values(metric{...}, label), and the source label of label_replace.
	labelValuesPattern  = regexp.MustCompile(`label_values\((.*),\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)$`)
	labelReplacePattern = regexp.MustCompile(`"[^"]*",\s*"[^"]*",\s*"([a-zA-Z_][a-zA-Z0-9_]*)",\s*"[^"]*"\)`)
)

// TestDashboard checks the queries of the Grafana dashboard against the
// metrics that tsigoat exposes: every metric that a query names exists, and
// every label that it matches, groups by or reads is a label of those metrics
// or of the scrape target.
//
// Every Go program exposes the process and runtime metrics: their queries
// select the job and the instance of tsigoat, whose variables have no
// allValue, so that All lists the targets of tsigoat rather than match every
// target of Prometheus.
func TestDashboard(t *testing.T) {
	t.Parallel()
	exposed := exposedLabels(t)

	content, err := os.ReadFile(dashboardFile)
	if err != nil {
		t.Fatal(err)
	}
	var dashboard struct {
		Panels []struct {
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
		Templating struct {
			List []struct {
				Name       string  `json:"name"`
				Type       string  `json:"type"`
				Definition string  `json:"definition"`
				AllValue   *string `json:"allValue"`
			} `json:"list"`
		} `json:"templating"`
	}
	if err := json.Unmarshal(content, &dashboard); err != nil {
		t.Fatal(err)
	}

	queries := 0
	for _, panel := range dashboard.Panels {
		for _, target := range panel.Targets {
			checkQuery(t, panel.Title, target.Expr, exposed)
			queries++
		}
	}
	for _, variable := range dashboard.Templating.List {
		if variable.Type != "query" {
			continue
		}
		m := labelValuesPattern.FindStringSubmatch(variable.Definition)
		if m == nil {
			t.Errorf("variable %s: %q is not label_values(selector, label)", variable.Name, variable.Definition)
			continue
		}
		checkQuery(t, "variable "+variable.Name, m[1], exposed)
		if (variable.Name == "job" || variable.Name == "instance") && variable.AllValue != nil {
			t.Errorf("variable %s: allValue %q, which matches the targets of other programs too", variable.Name, *variable.AllValue)
		}
		if !hasLabel(exposed, metricsOf(m[1]), m[2]) {
			t.Errorf("variable %s: label %s, which %v lack", variable.Name, m[2], metricsOf(m[1]))
		}
		queries++
	}
	if queries == 0 {
		t.Fatal("the dashboard has no query")
	}
}

// checkQuery checks the metrics and the labels of a PromQL query.
func checkQuery(t *testing.T, where, expr string, exposed map[string][]string) {
	t.Helper()
	metrics := metricsOf(expr)
	if len(metrics) == 0 {
		t.Errorf("%s: no metric in %q", where, expr)
	}
	for _, metric := range metrics {
		if _, ok := exposed[metric]; !ok {
			t.Errorf("%s: metric %s, which tsigoat does not expose", where, metric)
		}
	}
	for _, m := range selectorPattern.FindAllStringSubmatch(expr, -1) {
		if !strings.HasPrefix(m[1], "tsigoat_") {
			for _, matcher := range []string{`job=~"$job"`, `instance=~"$instance"`} {
				if !strings.Contains(m[2], matcher) {
					t.Errorf("%s: %s, which other programs expose too, without %s", where, m[1], matcher)
				}
			}
		}
		for _, matcher := range matcherPattern.FindAllStringSubmatch(m[2], -1) {
			if !hasLabel(exposed, []string{m[1]}, matcher[1]) {
				t.Errorf("%s: %s has no label %s", where, m[1], matcher[1])
			}
		}
	}
	var labels []string
	for _, m := range groupingPattern.FindAllStringSubmatch(expr, -1) {
		for label := range strings.SplitSeq(m[1], ",") {
			labels = append(labels, strings.TrimSpace(label))
		}
	}
	for _, m := range labelReplacePattern.FindAllStringSubmatch(expr, -1) {
		labels = append(labels, m[1])
	}
	for _, label := range labels {
		if !hasLabel(exposed, metrics, label) {
			t.Errorf("%s: label %s, which %v lack", where, label, metrics)
		}
	}
}

// metricsOf returns the metrics that the selectors of a query name, or the
// metric that a query is alone.
func metricsOf(expr string) []string {
	if expr = strings.TrimSpace(expr); metricPattern.MatchString(expr) {
		return []string{expr}
	}
	var metrics []string
	for _, m := range selectorPattern.FindAllStringSubmatch(expr, -1) {
		metrics = append(metrics, m[1])
	}
	return metrics
}

// hasLabel reports whether one of the metrics, or the scrape target, has the
// label.
func hasLabel(exposed map[string][]string, metrics []string, label string) bool {
	if slices.Contains(targetLabels, label) {
		return true
	}
	for _, metric := range metrics {
		if slices.Contains(exposed[metric], label) {
			return true
		}
	}
	return false
}

// exposedLabels returns the label names of every metric that tsigoat exposes,
// by the name that a query gives it: the _bucket, _sum and _count of a
// histogram or a summary.
func exposedLabels(t *testing.T) map[string][]string {
	t.Helper()
	m := newMetrics(t)
	// Every collector gets a series.
	m.Observe(&dnsserver.Answer{
		Opcode: "UPDATE", Rcode: "NOERROR", Zone: "example.test.", Key: "key.",
		Algorithm: "hmac-sha256.", Duration: time.Millisecond,
	})
	m.Observe(&dnsserver.Answer{Opcode: "UPDATE", Rcode: "NOTAUTH", TSIGError: "BADSIG"})
	b := m.Backend("pdns", memory.New())
	_, _ = b.Lookup(t.Context(), "example.test.", "example.test.")

	families, err := m.Gatherer().Gather()
	if err != nil {
		t.Fatal(err)
	}
	exposed := map[string][]string{}
	for _, family := range families {
		var labels []string
		for _, metric := range family.GetMetric() {
			for _, pair := range metric.GetLabel() {
				if !slices.Contains(labels, pair.GetName()) {
					labels = append(labels, pair.GetName())
				}
			}
		}
		name := family.GetName()
		sample := family.GetMetric()[0]
		switch {
		case sample.GetHistogram() != nil:
			exposed[name+"_bucket"] = append(append([]string{}, labels...), "le")
			exposed[name+"_sum"] = labels
			exposed[name+"_count"] = labels
		case sample.GetSummary() != nil:
			exposed[name] = append(append([]string{}, labels...), "quantile")
			exposed[name+"_sum"] = labels
			exposed[name+"_count"] = labels
		default:
			exposed[name] = labels
		}
	}
	for _, name := range []string{"tsigoat_dns_responses_total", "tsigoat_backend_call_duration_seconds_bucket", "process_cpu_seconds_total"} {
		if _, ok := exposed[name]; !ok {
			t.Fatalf("tsigoat does not expose %s: the test misses a collector", name)
		}
	}
	return exposed
}
