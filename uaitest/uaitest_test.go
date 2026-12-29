package uaitest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/fmind/uai"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/uaitest"
)

func TestUAITestConformanceHelpers(t *testing.T) {
	t.Parallel()

	// VerifyPureSDKIsolation passes on root uai package itself (zero transport/runner deps).
	if count := uaitest.VerifyPureSDKIsolation(t, ".."); count == 0 {
		t.Fatal("expected non-zero stdlib/core deps")
	}

	type pingIn struct {
		Q string `json:"q,omitzero"`
	}
	type pingOut struct {
		ID   string `json:"id"`
		Echo string `json:"echo"`
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	app := uai.NewApp("harness-demo", "0.1.0", "Harness demo service")
	app.SkillFS = fstest.MapFS{
		"skills/harness-demo/SKILL.md": {Data: []byte("---\nname: harness-demo\ndescription: Harness skill.\n---\n# Harness\n")},
	}
	app.PromptsFS = fstest.MapFS{
		"prompts/check.md": {Data: []byte("---\nname: check\ntitle: Check\ndescription: Check item\narguments:\n  - name: id\n    description: ID\n    required: true\n---\nCheck {{.id}}\n")},
	}
	app.Origins = []uai.Origin{{Name: "api", BaseURL: upstream.URL, MountPrefix: "/api"}}
	if err := uai.Handle(app, uai.OpSpec[pingIn, pingOut]{
		ID:          "items.ping",
		Summary:     "Ping items",
		CLIPath:     []string{"items", "ping"},
		HTTPMethod:  http.MethodGet,
		HTTPPath:    "/v1/ping",
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{ID: "1", Echo: "hi:" + in.Q}, nil
	}); err != nil {
		t.Fatal(err)
	}

	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"items", "ping", "--q", "ok"},
		ExpectOutputText: "hi:ok",
		SchemaOpID:       "items.ping",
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
		RejectPath: "/v1/ping?q=ok",
	})

	uaitest.VerifyNativeProxy(t, app.Origins, uaitest.ProxyOptions{
		ValidPaths:  []string{"/api/status"},
		TraversalAt: "/api",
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
	sJSON, err := manifest.GenerateServerJSON(app, "io.github.fmind/harness-demo", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"plugin.json": pJSON, "mcp.json": mJSON, "server.json": sJSON} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	uaitest.VerifyManifests(t, app, dir, uaitest.ManifestOptions{ServerName: "io.github.fmind/harness-demo"})
}
