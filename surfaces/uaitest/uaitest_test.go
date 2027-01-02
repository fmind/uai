package uaitest_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/fmind/uai"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/surfaces/uaitest"
)

func TestUAITestConformanceHelpers(t *testing.T) {
	t.Parallel()

	// VerifyPureSDKIsolation passes on root uai package itself (zero transport/runner deps).
	if count := uaitest.VerifyPureSDKIsolation(t, "github.com/fmind/uai"); count == 0 {
		t.Fatal("expected non-zero stdlib/core deps")
	}

	type pingIn struct {
		Q string `json:"q,omitzero"`
	}
	type pingOut struct {
		ID   string `json:"id"`
		Echo string `json:"echo"`
	}

	app := uai.NewApp("harness-demo", "0.2.0", "Harness demo service")
	app.SkillFS = fstest.MapFS{
		"skills/harness-demo/SKILL.md": {Data: []byte("---\nname: harness-demo\ndescription: Harness skill.\n---\n# Harness\n")},
	}
	app.PromptFS = fstest.MapFS{
		"prompts/check.md": {Data: []byte("---\nname: check\ntitle: Check\ndescription: Check item\narguments:\n  - name: id\n    description: ID\n    required: true\n---\nCheck {{.id}}\n")},
	}
	if err := uai.Handle(app, uai.OpSpec[pingIn, pingOut]{
		ID:          "items.ping",
		Summary:     "Ping items",
		CLIPath:     []string{"items", "ping"},
		HTTPMethod:  http.MethodGet,
		HTTPPath:    "/v1/ping",
		Annotations: uai.ReadOnly(),
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{ID: "1", Echo: "hi:" + in.Q}, nil
	}); err != nil {
		t.Fatal(err)
	}

	uai.MustHandleRead(app, uai.OpSpec[pingIn, pingOut]{
		ID:         "items.search",
		Summary:    "Search items via POST",
		HTTPMethod: http.MethodPost,
		HTTPPath:   "/v1/search",
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{ID: "2", Echo: "post:" + in.Q}, nil
	})

	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"items", "ping", "--q", "ok"},
		ExpectOutputText: "hi:ok",
		SchemaOpID:       "items.ping",
	})

	uaitest.VerifyMCPStdio(t, app, uaitest.MCPStdioOptions{
		ToolName:         "harness_demo_items_ping",
		ToolArgs:         map[string]any{"q": "ok"},
		ExpectOutputText: "hi:ok",
		SkillResourceURI: "skill://harness-demo/SKILL.md",
		PromptName:       "check",
		PromptArgs:       map[string]string{"id": "1"},
	})

	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		ToolName:         "harness_demo_items_ping",
		ToolArgs:         map[string]any{"q": "ok"},
		ExpectOutputText: "hi:ok",
		SkillResourceURI: "skill://harness-demo/SKILL.md",
		PromptName:       "check",
		PromptArgs:       map[string]string{"id": "1"},
	})

	uaitest.VerifyAgentHTTP(t, app, uaitest.AgentHTTPOptions{
		OpSchemaID: "items.ping",
		ProbePaths: []string{"/v1/ping?q=ok"},
		Probes: []uaitest.HTTPProbe{{
			Method:     http.MethodPost,
			Path:       "/v1/search",
			Body:       `{"q":"ok"}`,
			ExpectText: "post:ok",
		}},
		RejectPath:   "/v1/search",
		RejectMethod: http.MethodPost,
		RejectBody:   `{"q":"ok"}`,
	})

	dir := t.TempDir()
	pJSON, err := manifest.GeneratePluginJSON(app)
	if err != nil {
		t.Fatal(err)
	}
	mJSON, err := manifest.GenerateMCPJSON(app, "harness-demo")
	if err != nil {
		t.Fatal(err)
	}
	sJSON, err := manifest.GenerateServerJSON(app, manifest.ServerJSONOptions{
		RegistryName: "io.github.fmind/harness-demo",
		OCIImage:     "ghcr.io/fmind/harness-demo:0.2.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"plugin.json": pJSON, "mcp.json": mJSON, "server.json": sJSON} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	uaitest.VerifyManifests(t, app, dir, uaitest.ManifestOptions{
		ServerName: "io.github.fmind/harness-demo",
		OCIImage:   "ghcr.io/fmind/harness-demo:0.2.0",
	})
}
