package safeyaml_test

import (
	"strings"
	"testing"

	"github.com/fmind/uai/internal/safeyaml"
)

func TestUnmarshalStrictGuards(t *testing.T) {
	t.Parallel()

	type cfg struct {
		Name string `yaml:"name"`
	}
	var out cfg
	if err := safeyaml.UnmarshalStrict([]byte("name: ok\n"), &out); err != nil || out.Name != "ok" {
		t.Fatalf("valid YAML failed: out=%+v err=%v", out, err)
	}
	bad := []struct {
		name string
		raw  string
	}{
		{"oversized", "name: " + strings.Repeat("a", safeyaml.MaxYAMLBytes+10)},
		{"multidoc", "name: a\n---\nname: b\n"},
		{"alias", "a: &x hi\nname: *x\n"},
		{"duplicate", "name: a\nname: b\n"},
		{"unknown", "name: a\nextra: 1\n"},
	}
	for _, tc := range bad {
		var dst cfg
		if err := safeyaml.UnmarshalStrict([]byte(tc.raw), &dst); err == nil {
			t.Fatalf("expected %s YAML to fail", tc.name)
		}
	}
}
