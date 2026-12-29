package utcp_test

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fmind/uai"
	"github.com/fmind/uai/transport/utcp"
)

func TestGenerateManualAndHandler(t *testing.T) {
	t.Parallel()

	type getIn struct {
		ID string `json:"id"`
	}
	type getOut struct {
		ID string `json:"id"`
	}
	type writeIn struct {
		Name string `json:"name"`
	}
	type writeOut struct {
		OK bool `json:"ok"`
	}

	app := uai.NewApp("utcp-demo", "0.1.0", "UTCP demo service")
	if err := uai.HandleRead(app, uai.OpSpec[getIn, getOut]{
		ID:       "items.get",
		Summary:  "Get an item",
		HTTPPath: "/v1/items/{id}",
	}, func(_ context.Context, in getIn) (getOut, error) {
		return getOut(in), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := uai.Handle(app, uai.OpSpec[getIn, getOut]{
		ID:          "local.inspect",
		Summary:     "Inspect local item",
		Annotations: uai.LocalReadOnlyAnnotations(),
	}, func(_ context.Context, in getIn) (getOut, error) {
		return getOut(in), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := uai.HandleWrite(app, false, false, uai.OpSpec[writeIn, writeOut]{
		ID:       "items.create",
		Summary:  "Create an item",
		HTTPPath: "/v1/items",
	}, func(_ context.Context, _ writeIn) (writeOut, error) {
		return writeOut{OK: true}, nil
	}); err != nil {
		t.Fatal(err)
	}

	// Read-only default hides mutating ops and projects both HTTP and local CLI call templates.
	raw, err := utcp.GenerateManual(app, "https://api.example.com", false)
	if err != nil {
		t.Fatalf("GenerateManual error = %v", err)
	}
	var manual utcp.Manual
	if err := json.Unmarshal(raw, &manual); err != nil {
		t.Fatalf("unmarshal manual: %v", err)
	}
	if manual.UTCPVersion != utcp.UTCPVersion || len(manual.Tools) != 2 {
		t.Fatalf("unexpected read-only manual: %+v", manual)
	}
	if manual.Tools[0].ToolCallTemplate.CallTemplateType != "http" || manual.Tools[0].ToolCallTemplate.URL != "https://api.example.com/v1/items/{id}" {
		t.Fatalf("unexpected HTTP call template: %+v", manual.Tools[0].ToolCallTemplate)
	}
	if manual.Tools[1].ToolCallTemplate.CallTemplateType != "cli" || manual.Tools[1].ToolCallTemplate.Commands[0].Command != "utcp-demo local inspect" {
		t.Fatalf("unexpected CLI call template: %+v", manual.Tools[1].ToolCallTemplate)
	}

	// AllowMutations exposes POST op with application/json Content-Type.
	h, err := utcp.Handler(app, "https://api.example.com", true)
	if err != nil {
		t.Fatalf("Handler error = %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/.well-known/utcp", http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items.create"`) || !strings.Contains(rec.Body.String(), `"application/json"`) {
		t.Fatalf("unexpected handler response: code=%d body=%s", rec.Code, rec.Body.String())
	}
}
