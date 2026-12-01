//go:build chart

package chart

import (
	"reflect"
	"testing"

	"github.com/enix/tsigoat/internal/config"
)

// writtenOut is the configuration that the template of
// valid/config-template.yaml describes, without a template.
const writtenOut = `
keys:
  - name: admin.
    secretFile: /run/secrets/tsigoat/admin
  - name: dhcp.
    algorithm: hmac-sha512
    secretFile: /run/secrets/tsigoat/dhcp
  - name: alpha.tenants.
    secretFile: /run/secrets/tsigoat/tenant-alpha
  - name: beta.tenants.
    secretFile: /run/secrets/tsigoat/tenant-beta
backends:
  - name: pdns
    type: powerdns
    powerdns:
      url: http://pdns.example.test:8081
      apiKeyFile: /run/secrets/tsigoat/pdns
zones:
  - name: example.test.
    keys: [admin.]
    policy:
      - key: dhcp.
        names: ["*.lan.example.test."]
        types: [A, AAAA]
        maxTTL: 2147483647
      - key: alpha.tenants.
        acme: ["alpha.example.test.", "**.alpha.example.test."]
        maxTTL: 120
      - key: beta.tenants.
        acme:
          - "beta-eu.example.test."
          - "**.beta-eu.example.test."
          - "beta-us.example.test."
          - "**.beta-us.example.test."
        maxTTL: 120
`

// TestConfigTemplate checks that the chart renders configTemplate with its
// values, into the configuration that tsigoat reads from the same settings
// written out: the loops, and the numbers, which the chart parses and writes
// again.
func TestConfigTemplate(t *testing.T) {
	t.Parallel()
	rendered := render(t, "valid/config-template.yaml").one(t, "ConfigMap").Data["config.yaml"]
	parse := func(data string) *config.Config {
		t.Helper()
		c, _, err := config.Parse([]byte(data), config.Options{
			ReadFile:  func(string) ([]byte, error) { return []byte(placeholderSecret), nil },
			LookupEnv: func(string) (string, bool) { return "", false },
		})
		if err != nil {
			t.Fatalf("the configuration is invalid:\n%v\n---\n%s", err, data)
		}
		return c
	}
	if got, want := parse(rendered), parse(writtenOut); !reflect.DeepEqual(got, want) {
		t.Errorf("the template renders another configuration than the one written out:\n%s", rendered)
	}
}
