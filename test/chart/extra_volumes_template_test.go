//go:build chart

package chart

import (
	"reflect"
	"testing"

	"go.yaml.in/yaml/v4"
)

// writtenOutVolumes are the volumes that valid/extra-volumes-template.yaml
// describes after the one of the configuration, without a template.
const writtenOutVolumes = `
- name: pdns-ca
  configMap:
    name: pdns-ca
- name: secrets
  projected:
    defaultMode: 292 # 0444
    sources:
      - secret:
          name: pdns
          items: [{key: api-key, path: pdns}]
      - secret:
          name: tenant-alpha
          items: [{key: secret, path: tenant-alpha}]
      - secret:
          name: tenant-beta
          items: [{key: secret, path: tenant-beta}]
`

// TestExtraVolumesTemplate checks that the chart renders extraVolumesTemplate
// with its values, into the volumes of the same settings written out, after
// those of extraVolumes: the loop, and the file mode, which the chart parses
// and writes again.
func TestExtraVolumesTemplate(t *testing.T) {
	t.Parallel()
	type podVolumes struct {
		Template struct {
			Spec struct {
				Volumes []map[string]any `yaml:"volumes"`
			} `yaml:"spec"`
		} `yaml:"template"`
	}
	deployment := render(t, "valid/extra-volumes-template.yaml").one(t, "Deployment")
	got := spec[podVolumes](t, deployment).Template.Spec.Volumes
	var want []map[string]any
	if err := yaml.Unmarshal([]byte(writtenOutVolumes), &want); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[0]["name"] != "config" {
		t.Fatalf("volumes %v, want the one of the configuration first", got)
	}
	if !reflect.DeepEqual(got[1:], want) {
		t.Errorf("the template renders other volumes than those written out:\n%v\nwant:\n%v", got[1:], want)
	}
}
