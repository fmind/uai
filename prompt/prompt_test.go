package prompt_test

import (
	"bytes"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fmind/uai/prompt"
)

func TestPromptEdgesCRLFOptionalAndCaps(t *testing.T) {
	t.Parallel()

	// Nil catalog methods fail safely without panic.
	var nilCat *prompt.Catalog
	if err := nilCat.Check(nil); err != nil {
		t.Fatalf("nil Catalog.Check() = %v", err)
	}
	if nilCat.Prompts() != nil {
		t.Fatal("expected nil prompts on nil catalog")
	}
	if _, ok := nilCat.Get("x"); ok {
		t.Fatal("expected false on nil catalog Get")
	}

	// CRLF frontmatter + optional {{if .opt}} works cleanly.
	fsys := fstest.MapFS{
		"prompts/greet.md": {
			Data: []byte("---\r\nname: greet\r\ntitle: Greet\r\ndescription: Greet user\r\narguments:\r\n  - name: who\r\n    description: Target\r\n    required: true\r\n  - name: note\r\n    description: Optional note\r\n---\r\nHello {{.who}}{{if .note}} ({{.note}}){{end}}\r\n"),
		},
	}
	cat, err := prompt.Load(fsys)
	if err != nil {
		t.Fatalf("prompt.Load(CRLF) error = %v", err)
	}
	if err := cat.Check(nil); err != nil {
		t.Fatalf("cat.Check(nil) error = %v", err)
	}
	p, ok := cat.Get("greet")
	if !ok {
		t.Fatal("expected greet prompt")
	}
	out1, err := p.Render(map[string]string{"who": "Alice"})
	if err != nil || strings.TrimSpace(out1) != "Hello Alice" {
		t.Fatalf("optional omitted render = %q, %v", out1, err)
	}
	out2, err := p.Render(map[string]string{"who": "Alice", "note": "VIP"})
	if err != nil || strings.TrimSpace(out2) != "Hello Alice (VIP)" {
		t.Fatalf("optional present render = %q, %v", out2, err)
	}

	// Undeclared template variable fails closed via missingkey=error during Check.
	badTmplFS := fstest.MapFS{
		"prompts/bad.md": {
			Data: []byte("---\nname: bad\ntitle: Bad\ndescription: Bad\n---\nHello {{.undeclared}}\n"),
		},
	}
	badCat, err := prompt.Load(badTmplFS)
	if err != nil {
		t.Fatal(err)
	}
	if err := badCat.Check(nil); err == nil {
		t.Fatal("expected missingkey=error on undeclared template variable")
	}

	// Source size cap and rendered size cap fail closed.
	oversized := append([]byte("---\nname: big\ntitle: Big\ndescription: Big\n---\n"), bytes.Repeat([]byte("a"), prompt.MaxSourceBytes+10)...)
	if _, err := prompt.Load(fstest.MapFS{"prompts/big.md": {Data: oversized}}); err == nil {
		t.Fatal("expected MaxSourceBytes rejection")
	}

	// Rendered output > MaxRenderedBytes fails closed.
	var repeatBody strings.Builder
	repeatBody.WriteString("---\nname: expand\ntitle: Expand\ndescription: Expand\narguments:\n  - name: chunk\n    description: Chunk\n    required: true\n    max_length: 4000\n---\n")
	for range 40 {
		repeatBody.WriteString("{{.chunk}}")
	}
	expCat, err := prompt.Load(fstest.MapFS{"prompts/expand.md": {Data: []byte(repeatBody.String())}})
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := expCat.Get("expand")
	if _, err := ep.Render(map[string]string{"chunk": strings.Repeat("x", 4000)}); err == nil {
		t.Fatal("expected MaxRenderedBytes rejection")
	}
}
