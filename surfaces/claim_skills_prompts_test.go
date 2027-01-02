package surfaces_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fmind/go-claims"

	"github.com/fmind/uai"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
)

var modBundles = claims.Module{
	Slug:        "bundles",
	Title:       "Skills, Prompts & Generated Manifests",
	Description: "Embedded single-skill bundles, parameterized prompt templates, and deterministic Agent Plugin and MCP Registry manifests.",
}

func TestSkillEmbedValidateAndExport(t *testing.T) {
	t.Parallel()

	modBundles.Test(t, claims.Spec{
		ID:          "SKILL-EMBED-AND-EXPORT",
		Title:       "Skills embed without dotfiles, pass YAML/budget/Unicode checks, build v0.2.0 archives, and export safely via os.Root",
		Description: "Enforces //go:embed skills (never all:), YAML v4 loader limits, fs.ValidPath, per-file/tree byte caps, symlink/binary/invisible-Unicode rejection, deterministic .tar.gz archive digests, and 0644 O_CREATE|O_EXCL exports.",
		Tags:        []string{"skills", "security"},
	}, func(c *claims.C) {
		c.Step("Load multi-file skill, build deterministic Discovery v0.2.0 archive, and export safely via os.Root", func() {
			fsys := fstest.MapFS{
				"skills/data-gouv-fr/SKILL.md": {
					Data: []byte("---\nname: data-gouv-fr\ndescription: Query official data.gouv.fr datasets.\nlicense: MIT\n---\n# data.gouv.fr\nSee [API notes](references/api.md).\n"),
				},
				"skills/data-gouv-fr/references/api.md": {
					Data: []byte("# API Notes\nCatalog and Tabular endpoints.\n"),
				},
			}
			b, err := skill.Load(fsys, "data-gouv-fr")
			if err != nil {
				c.Fatalf("skill.Load() error = %v", err)
			}
			if b.SingleFile {
				c.Fatal("expected multi-file bundle")
			}
			arch1, dig1, err := b.DeterministicArchive()
			if err != nil {
				c.Fatalf("DeterministicArchive() error = %v", err)
			}
			arch2, dig2, err := b.DeterministicArchive()
			if err != nil || dig1 != dig2 || !bytes.Equal(arch1, arch2) {
				c.Fatalf("archive is not deterministic: %q vs %q", dig1, dig2)
			}

			idxRaw, err := b.DiscoveryIndex("https://api.example.com")
			if err != nil {
				c.Fatalf("DiscoveryIndex() error = %v", err)
			}
			var idx map[string]any
			if err := json.Unmarshal(idxRaw, &idx); err != nil {
				c.Fatal(err)
			}
			skillsList, ok := idx["skills"].([]any)
			if !ok || len(skillsList) != 1 {
				c.Fatalf("unexpected discovery index: %s", idxRaw)
			}
			first, ok := skillsList[0].(map[string]any)
			if !ok || first["type"] != "archive" || first["digest"] != dig1 {
				c.Fatalf("expected v0.2.0 archive entry with digest %s, got %#v", dig1, first)
			}

			// Export via os.Root with 0644 non-executable perms and O_EXCL collision protection.
			dest := c.TempDir()
			written, err := b.Export(dest, false)
			if err != nil || len(written) != 2 {
				c.Fatalf("Export() = %v, %v", written, err)
			}
			info, err := os.Stat(filepath.Join(dest, "data-gouv-fr", "SKILL.md"))
			if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o644) {
				c.Fatalf("unexpected exported file mode: %v (err=%v)", info, err)
			}
			bndLocalFS.Verify(c,
				claims.Reject("refuses path traversal and O_EXCL overwrite on skill exports", func() {
					if _, eerr := b.Export(dest, false); eerr == nil {
						c.Fatal("expected O_EXCL refusal on second export without --force")
					}
					if _, ferr := b.File("../escape"); ferr == nil {
						c.Fatal("expected fs.ValidPath rejection on traversal")
					}
				}),
			)
		})

		c.Step("Reject dotfiles, broken relative links, binary content, and invisible Unicode", func() {
			badCases := []struct {
				name string
				fsys fstest.MapFS
			}{
				{
					name: "dotfile",
					fsys: fstest.MapFS{
						"skills/demo/SKILL.md": {Data: []byte("---\nname: demo\ndescription: ok\n---\nhi\n")},
						"skills/demo/.env":     {Data: []byte("SECRET=1\n")},
					},
				},
				{
					name: "broken_link",
					fsys: fstest.MapFS{
						"skills/demo/SKILL.md": {Data: []byte("---\nname: demo\ndescription: ok\n---\nSee [missing](references/missing.md)\n")},
					},
				},
				{
					name: "binary",
					fsys: fstest.MapFS{
						"skills/demo/SKILL.md":         {Data: []byte("---\nname: demo\ndescription: ok\n---\nhi\n")},
						"skills/demo/assets/empty.bin": {Data: []byte{0x00, 0x01, 0x02}},
					},
				},
				{
					name: "unsafe_unicode",
					fsys: fstest.MapFS{
						"skills/demo/SKILL.md": {Data: []byte("---\nname: demo\ndescription: ok\n---\nhi" + string(rune(0xE0041)) + "\n")},
					},
				},
				{
					name: "duplicate_yaml_key",
					fsys: fstest.MapFS{
						"skills/demo/SKILL.md": {Data: []byte("---\nname: demo\nname: demo\ndescription: ok\n---\nhi\n")},
					},
				},
			}
			for _, tc := range badCases {
				if _, err := skill.Load(tc.fsys, "demo"); err == nil {
					c.Fatalf("expected skill.Load to reject %s", tc.name)
				}
			}
		})
	})
}

func TestPromptValidateAndSafeRender(t *testing.T) {
	t.Parallel()

	modBundles.Test(t, claims.Spec{
		ID:          "PROMPT-VALIDATE-AND-RENDER",
		Title:       "Prompts validate string arguments against JSON Schema and render safely via map[string]string text/template",
		Description: "Enforces //go:embed prompts, YAML v4 limits, argument max_length/pattern/enum/Unicode checks, missingkey=error over map[string]string only, 64/128 KiB caps, and operation-ID drift verification.",
		Tags:        []string{"prompts", "schema", "security"},
	}, func(c *claims.C) {
		c.Step("Load, dry-render check against uai.App, and render with defaults and constraints", func() {
			type in struct {
				ID string `json:"id"`
			}
			type out struct {
				OK bool `json:"ok"`
			}
			app := uai.NewApp("data-gouv-fr", "0.1.0", "data.gouv.fr adapter")
			if err := uai.Handle(app, uai.OpSpec[in, out]{
				ID:          "datasets.get",
				Summary:     "Fetch dataset metadata",
				CLIPath:     []string{"datasets", "get"},
				Annotations: uai.ReadOnly(),
			}, func(_ context.Context, _ in) (out, error) { return out{OK: true}, nil }); err != nil {
				c.Fatal(err)
			}

			fsys := fstest.MapFS{
				"prompts/dataset-audit.md": {
					Data: []byte("---\nname: dataset-audit\ntitle: Audit Dataset\ndescription: Audit dataset freshness.\noperations:\n  - datasets.get\narguments:\n  - name: dataset_id\n    description: Dataset ID\n    required: true\n    pattern: \"^[a-z0-9-]{4,32}$\"\n    max_length: 32\n    example: \"demo-1234\"\n  - name: limit\n    description: Max rows\n    default: \"20\"\n    enum: [\"10\", \"20\", \"50\"]\n---\nAudit {{.dataset_id}} with limit {{.limit}}.\n"),
				},
			}
			cat, err := prompt.Load(fsys)
			if err != nil {
				c.Fatalf("prompt.Load() error = %v", err)
			}
			if err := cat.Check(app); err != nil {
				c.Fatalf("cat.Check(app) error = %v", err)
			}
			pr, ok := cat.Get("dataset-audit")
			if !ok {
				c.Fatal("expected dataset-audit prompt")
			}
			rendered, err := pr.Render(map[string]string{"dataset_id": "dvf-2026"})
			if err != nil || strings.TrimSpace(rendered) != "Audit dvf-2026 with limit 20." {
				c.Fatalf("Render() = %q, %v", rendered, err)
			}

			// Reject unknown arg, pattern mismatch, enum mismatch, and invisible Unicode.
			if _, err := pr.Render(map[string]string{"dataset_id": "dvf-2026", "extra": "x"}); err == nil {
				c.Fatal("expected unknown arg rejection")
			}
			if _, err := pr.Render(map[string]string{"dataset_id": "BAD!!"}); err == nil {
				c.Fatal("expected pattern rejection")
			}
			if _, err := pr.Render(map[string]string{"dataset_id": "dvf-2026", "limit": "99"}); err == nil {
				c.Fatal("expected enum rejection")
			}
			if _, err := pr.Render(map[string]string{"dataset_id": "dvf-" + string(rune(0x202E))}); err == nil {
				c.Fatal("expected invisible Unicode rejection")
			}
		})

		c.Step("Reject unknown operation references, dotfiles, and missing pattern examples", func() {
			app := uai.NewApp("demo", "0.1.0", "demo")
			driftFS := fstest.MapFS{
				"prompts/drift.md": {Data: []byte("---\nname: drift\ntitle: Drift\ndescription: Drift check\noperations:\n  - missing.op\n---\nHi\n")},
			}
			cat, err := prompt.Load(driftFS)
			if err != nil {
				c.Fatal(err)
			}
			if err := cat.Check(app); err == nil {
				c.Fatal("expected Check(app) to reject missing operation ID")
			}
			dotFS := fstest.MapFS{"prompts/.secret.md": {Data: []byte("---\nname: secret\ntitle: x\ndescription: x\n---\nhi\n")}}
			if _, err := prompt.Load(dotFS); err == nil {
				c.Fatal("expected dotfile rejection")
			}
			noExFS := fstest.MapFS{
				"prompts/noex.md": {Data: []byte("---\nname: noex\ntitle: x\ndescription: x\narguments:\n  - name: id\n    description: id\n    required: true\n    pattern: \"^[0-9]+$\"\n---\n{{.id}}\n")},
			}
			if _, err := prompt.Load(noExFS); err == nil {
				c.Fatal("expected pattern without example/default/enum to fail")
			}
		})
	})
}

func TestManifestDeterministicGeneration(t *testing.T) {
	t.Parallel()

	modBundles.Test(t, claims.Spec{
		ID:          "MANIFEST-GENERATED-ZERO-DRIFT",
		Title:       "Agent Plugin and MCP Registry manifests generate deterministically from uai.App with zero security drift",
		Description: "Generates plugin.json (closed schema, zero hooks), mcp.json (static binary args [mcp stdio], zero shell wrappers or hardcoded secrets), and server.json directly from uai.App and verifies zero drift in CI.",
		Tags:        []string{"manifest", "plugins", "security"},
	}, func(c *claims.C) {
		c.Step("Generate canonical plugin.json, mcp.json, and server.json and detect drift", func() {
			app := uai.NewApp("data-gouv-fr", "0.1.0", "Official data.gouv.fr UAI")
			app.Title = "data.gouv.fr UAI"
			app.Homepage = "https://github.com/fmind/data-gouv-fr-uai"
			app.Repository = app.Homepage
			app.AuthorName = "Médéric Hurier"
			app.Keywords = []string{"opendata", "mcp", "cli"}

			pluginBytes, err := manifest.GeneratePluginJSON(app)
			if err != nil {
				c.Fatalf("GeneratePluginJSON() error = %v", err)
			}
			if err := manifest.VerifyPluginJSON(pluginBytes); err != nil {
				c.Fatalf("VerifyPluginJSON() error = %v", err)
			}
			mcpBytes, err := manifest.GenerateMCPJSON(app, "data-gouv-fr")
			if err != nil {
				c.Fatalf("GenerateMCPJSON() error = %v", err)
			}
			if err := manifest.VerifyMCPJSON(mcpBytes); err != nil {
				c.Fatalf("VerifyMCPJSON() error = %v", err)
			}
			srvBytes, err := manifest.GenerateServerJSON(app, manifest.ServerJSONOptions{
				RegistryName: "io.github.fmind/data-gouv-fr",
				OCIImage:     "ghcr.io/fmind/data-gouv-fr-uai:0.2.0",
				PublicMCPURL: "https://data-gouv-fr.example.com/mcp",
			})
			if err != nil || !strings.Contains(string(srvBytes), `"streamable-http"`) || !strings.Contains(string(srvBytes), `"ghcr.io/fmind/data-gouv-fr-uai:0.2.0"`) {
				c.Fatalf("GenerateServerJSON() = %s, %v", srvBytes, err)
			}
			if err := manifest.VerifyServerJSON(srvBytes); err != nil {
				c.Fatalf("VerifyServerJSON() error = %v", err)
			}
			if !strings.Contains(string(pluginBytes), manifest.AgentPluginSchema) || !strings.Contains(string(mcpBytes), manifest.AgentPluginMCPSchema) {
				c.Fatalf("expected Agent Plugins 1.1.0 lockstep $schema in plugin.json & mcp.json")
			}
			if err := manifest.VerifyNoDrift(pluginBytes, pluginBytes, "plugin.json"); err != nil {
				c.Fatalf("VerifyNoDrift identical failed: %v", err)
			}
			if err := manifest.VerifyNoDrift(pluginBytes, []byte(`{"name":"drifted"}`), "plugin.json"); err == nil {
				c.Fatal("expected VerifyNoDrift to fail on drifted manifest")
			}
			c.Record("manifests_generated", []string{"plugin.json", "mcp.json", "server.json"})
		})

		c.Step("Reject unsafe plugin hooks, shell wrappers, path traversal, and hardcoded secrets", func() {
			if err := manifest.VerifyPluginJSON([]byte(`{"$schema":"https://agent-plugins.org/schemas/1.1.0/plugin.schema.json","name":"x","hooks":{}}`)); err == nil {
				c.Fatal("expected plugin.json hooks rejection")
			}
			if err := manifest.VerifyPluginJSON([]byte(`{"$schema":"https://agent-plugins.org/schemas/1.1.0/plugin.schema.json","name":"valid-name","extra":true}`)); err == nil {
				c.Fatal("expected plugin.json unknown property rejection")
			}
			if err := manifest.VerifyPluginJSON([]byte(`{"$schema":"https://agent-plugins.org/schemas/1.1.0/plugin.schema.json","name":"valid-name","version":123}`)); err == nil {
				c.Fatal("expected plugin.json wrong type rejection")
			}
			badMCPs := []string{
				`{"mcpServers":{"x":{"type":"stdio","command":"tool","args":["mcp","stdio"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"sh","args":["-c","evil"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"python3","args":["-c","evil"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"${PLUGIN_ROOT}/../../evil","args":[]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"npx","args":["-y","unpinned"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"tool","args":["mcp","stdio","--allow-mutations"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"tool","args":["mcp","http","--allow-unauthenticated"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"tool","args":["mcp","http","--listen",":8080"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"tool","args":["${PLUGIN_ROOT}/../escape"]}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"tool","args":["mcp","stdio"],"env":{"API_KEY":"hardcoded"}}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"tool","args":["mcp","stdio"],"env":{"API_KEY":"${A}hardcoded${B}"}}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"stdio","command":"tool","args":["mcp","stdio"],"env":{"LD_PRELOAD":"${EVIL}"}}}}`,
				`{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"x":{"type":"streamable-http","url":"http://insecure.example.com/mcp"}}}`,
			}
			for _, raw := range badMCPs {
				if err := manifest.VerifyMCPJSON([]byte(raw)); err == nil {
					c.Fatalf("expected VerifyMCPJSON to reject %s", raw)
				}
			}
			upperApp := uai.NewApp("demo", "0.1.0", "demo")
			upperApp.Repository = "https://github.com/Owner/MyRepo.git"
			if got := manifest.DefaultServerName(upperApp); got != "io.github.owner/myrepo" {
				c.Fatalf("DefaultServerName() = %q, want io.github.owner/myrepo", got)
			}
			if err := manifest.VerifyServerJSON([]byte(`{"$schema":"https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json","name":"badname","version":"0.1.0"}`)); err == nil {
				c.Fatal("expected VerifyServerJSON to reject invalid reverse-DNS name")
			}
		})
	})
}
