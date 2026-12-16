//go:build chart

package chart

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestGrafanaDashboard checks the ConfigMap of the Grafana dashboard: absent
// by default; with valid/monitoring.yaml, in the namespace that the values
// name, with the label of the sidecar over extraLabels, the folder in its
// annotation, and the dashboard of chart/dashboards as it stands.
func TestGrafanaDashboard(t *testing.T) {
	t.Parallel()

	if _, ok := render(t, "valid/minimal.yaml")["ConfigMap"]["tsigoat-dashboard"]; ok {
		t.Error("the dashboard ConfigMap exists by default")
	}

	o, ok := render(t, "valid/monitoring.yaml")["ConfigMap"]["tsigoat-dashboard"]
	if !ok {
		t.Fatal("no ConfigMap tsigoat-dashboard")
	}
	if o.Metadata.Namespace != "monitoring" {
		t.Errorf("namespace %q, want the one of the values, monitoring", o.Metadata.Namespace)
	}
	for key, want := range map[string]string{"grafana_dashboard": "1", "team": "dns"} {
		if got := o.Metadata.Labels[key]; got != want {
			t.Errorf("label %s = %q, want %q", key, got, want)
		}
	}
	for key, want := range map[string]string{"grafana_folder": "DNS", "note": "the dashboard of tsigoat"} {
		if got := o.Metadata.Annotations[key]; got != want {
			t.Errorf("annotation %s = %q, want %q", key, got, want)
		}
	}

	file, err := os.ReadFile(chartDir + "/dashboards/tsigoat.json")
	if err != nil {
		t.Fatal(err)
	}
	data := o.Data["tsigoat.json"]
	if data != strings.TrimSuffix(string(file), "\n") {
		t.Error("the ConfigMap holds another dashboard than chart/dashboards/tsigoat.json")
	}
	var dashboard struct {
		UID    string `json:"uid"`
		Panels []any  `json:"panels"`
	}
	if err := json.Unmarshal([]byte(data), &dashboard); err != nil {
		t.Fatalf("the dashboard is not JSON: %v", err)
	}
	if dashboard.UID != "tsigoat" || len(dashboard.Panels) == 0 {
		t.Errorf("dashboard uid %q with %d panels, want uid tsigoat and panels", dashboard.UID, len(dashboard.Panels))
	}
}
