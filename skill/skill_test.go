package skill_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fmind/uai/skill"
)

func TestSingleFileSkillAndForceExport(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"skills/solo/SKILL.md": {Data: []byte("---\nname: solo\ndescription: Single file skill.\n---\n# Solo\n")},
	}
	b, err := skill.Load(fsys, "solo")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !b.SingleFile {
		t.Fatal("expected SingleFile=true")
	}
	idx, err := b.DiscoveryIndex("https://solo.example.com")
	if err != nil || !strings.Contains(string(idx), `"type": "skill-md"`) {
		t.Fatalf("expected skill-md index, got %s (err=%v)", idx, err)
	}
	if _, err := b.File("SKILL.md"); err != nil {
		t.Fatalf("File(SKILL.md) error = %v", err)
	}
	dir := t.TempDir()
	if _, err := b.Export(dir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Export(dir, true); err != nil {
		t.Fatalf("Export(force=true) error = %v", err)
	}
	// Reject invalid slug and missing SKILL.md.
	if _, err := skill.Load(fsys, "Bad_Slug"); err == nil {
		t.Fatal("expected invalid slug rejection")
	}
	if _, err := skill.Load(fstest.MapFS{"skills/empty/README.md": {Data: []byte("hi")}}, "empty"); err == nil {
		t.Fatal("expected missing SKILL.md rejection")
	}
}
