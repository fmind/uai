package manifest_test

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/manifest"
)

func TestUpstreamManifestSchemas(t *testing.T) {
	t.Parallel()

	type getIn struct {
		ID string `json:"id"`
	}
	type getOut struct {
		ID string `json:"id"`
	}

	app := uai.NewApp("weather", "0.2.0", "Official weather UAI adapter projecting CLI, MCP, and HTTP.")
	app.Title = "Weather UAI"
	app.Homepage = "https://github.com/fmind/weather-uai"
	app.Repository = "https://github.com/fmind/weather-uai"
	app.License = "MIT"
	app.AuthorName = "Médéric Hurier (Fmind)"
	app.AuthorEmail = "github@fmind.dev"
	app.Keywords = []string{"weather", "uai", "mcp", "cli"}
	app.Origins = []uai.Origin{{Name: "api", BaseURL: "https://api.weather.example.com", SecretName: "WEATHER_API_KEY"}}
	if err := uai.HandleRead(app, uai.OpSpec[getIn, getOut]{
		ID:       "forecast.get",
		Summary:  "Get forecast",
		HTTPPath: "/v1/forecast/{id}",
		Auth:     uai.AuthSpec{Mode: uai.AuthOptional, Secrets: []string{"WEATHER_API_KEY"}},
	}, func(_ context.Context, in getIn) (getOut, error) {
		return getOut(in), nil
	}); err != nil {
		t.Fatal(err)
	}

	pluginJSON, err := manifest.GeneratePluginJSON(app)
	if err != nil {
		t.Fatalf("GeneratePluginJSON: %v", err)
	}
	mcpJSON, err := manifest.GenerateMCPJSON(app, "weather")
	if err != nil {
		t.Fatalf("GenerateMCPJSON: %v", err)
	}
	serverLocalJSON, err := manifest.GenerateServerJSON(app, manifest.ServerJSONOptions{
		RegistryName: "io.github.fmind/weather-uai",
		OCIImage:     "ghcr.io/fmind/weather-uai",
	})
	if err != nil {
		t.Fatalf("GenerateServerJSON(local): %v", err)
	}
	serverRemoteJSON, err := manifest.GenerateServerJSON(app, manifest.ServerJSONOptions{
		RegistryName: "io.github.fmind/weather-uai",
		PublicMCPURL: "https://weather.example.com/mcp",
	})
	if err != nil {
		t.Fatalf("GenerateServerJSON(remote): %v", err)
	}
	if _, err := manifest.GenerateServerJSON(app, manifest.ServerJSONOptions{
		RegistryName: "io.github.fmind/weather-uai",
	}); err == nil {
		t.Fatal("expected GenerateServerJSON without OCIImage or PublicMCPURL to fail closed")
	}

	cases := []struct {
		name       string
		schemaFile string
		schemaURL  string
		instances  [][]byte
	}{
		{
			name:       "agent-plugins-1.1.0-plugin",
			schemaFile: filepath.Join("testdata", "schemas", "plugin-1.1.0.schema.json"),
			schemaURL:  manifest.AgentPluginSchema,
			instances:  [][]byte{pluginJSON},
		},
		{
			name:       "agent-plugins-1.1.0-mcp",
			schemaFile: filepath.Join("testdata", "schemas", "mcp-1.1.0.schema.json"),
			schemaURL:  manifest.AgentPluginMCPSchema,
			instances:  [][]byte{mcpJSON},
		},
		{
			name:       "mcp-registry-2025-12-11-server",
			schemaFile: filepath.Join("testdata", "schemas", "server-2025-12-11.schema.json"),
			schemaURL:  manifest.MCPRegistrySchema,
			instances:  [][]byte{serverLocalJSON, serverRemoteJSON},
		},
	}

	online := os.Getenv("UAI_ONLINE_SCHEMAS") == "1"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vendored, err := os.ReadFile(tc.schemaFile)
			if err != nil {
				t.Fatalf("read vendored schema %s: %v", tc.schemaFile, err)
			}
			validateAgainstSchemaBytes(t, vendored, tc.instances)

			if online {
				live := fetchLiveSchema(t, tc.schemaURL)
				validateAgainstSchemaBytes(t, live, tc.instances)
			}
		})
	}
}

func validateAgainstSchemaBytes(t *testing.T, schemaRaw []byte, instances [][]byte) {
	t.Helper()
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemaRaw, &schema); err != nil {
		t.Fatalf("unmarshal upstream JSON Schema: %v", err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		t.Fatalf("resolve upstream JSON Schema: %v", err)
	}
	for i, instRaw := range instances {
		var instance any
		if err := json.Unmarshal(instRaw, &instance); err != nil {
			t.Fatalf("unmarshal generated manifest #%d: %v", i, err)
		}
		if err := resolved.Validate(instance); err != nil {
			t.Fatalf("generated manifest #%d failed official upstream JSON Schema validation: %v\nmanifest:\n%s", i, err, instRaw)
		}
	}
}

func fetchLiveSchema(t *testing.T, rawURL string) []byte {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse schema URL %q: %v", rawURL, err)
	}
	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:     []string{u.Hostname()},
		Timeout:          15 * time.Second,
		MaxResponseBytes: 1 << 20,
		MaxRetries:       1,
	})
	if err != nil {
		t.Fatalf("create schema httpclient: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		t.Fatalf("build request for %s: %v", rawURL, err)
	}
	resp, err := hc.Do(t.Context(), req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch live schema %s failed: status=%d err=%v", rawURL, resp.StatusCode, err)
	}
	return resp.Body
}
