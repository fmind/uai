// Package utcp projects a uai.App into a deterministic Universal Tool Calling
// Protocol (UTCP) JSON manual served via `<tool> utcp` and `/.well-known/utcp`
// with zero external dependencies.
package utcp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
)

// ManualVersion and UTCPVersion identify the emitted UTCP manual schema.
const (
	ManualVersion = "1.0.0"
	UTCPVersion   = "1.0.0"
)

// Manual models a deterministic UTCP JSON manual projected from uai.App.
type Manual struct {
	ManualVersion string `json:"manual_version"`
	UTCPVersion   string `json:"utcp_version"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Description   string `json:"description,omitzero"`
	Tools         []Tool `json:"tools"`
}

// Tool describes one UTCP-callable operation and its call template.
type Tool struct {
	Name             string             `json:"name"`
	Description      string             `json:"description"`
	Inputs           *jsonschema.Schema `json:"inputs"`
	Outputs          *jsonschema.Schema `json:"outputs"`
	Tags             []string           `json:"tags,omitempty"`
	ToolCallTemplate CallTemplate       `json:"tool_call_template"`
}

// CallTemplate specifies how a UTCP client invokes an HTTP or CLI UAI tool.
type CallTemplate struct {
	Name             string            `json:"name"`
	CallTemplateType string            `json:"call_template_type"`
	HTTPMethod       string            `json:"http_method,omitzero"`
	URL              string            `json:"url,omitzero"`
	ContentType      string            `json:"content_type,omitzero"`
	Headers          map[string]string `json:"headers,omitempty"`
	Commands         []CommandStep     `json:"commands,omitempty"`
}

// CommandStep represents a single CLI command step for non-HTTP local tools.
type CommandStep struct {
	Command string `json:"command"`
}

// GenerateManual deterministically builds a UTCP JSON manual from app.
// Operations with HTTPPath emit "http" templates anchored at baseURL; local
// non-HTTP operations emit "cli" templates invoking the static binary.
func GenerateManual(app *uai.App, baseURL string, allowMutations bool) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	manual := Manual{
		ManualVersion: ManualVersion,
		UTCPVersion:   UTCPVersion,
		Name:          app.Name,
		Version:       app.Version,
		Description:   app.Description,
		Tools:         make([]Tool, 0, len(app.Operations())),
	}
	for _, op := range app.Operations() {
		if !op.Annotations.ReadOnly && !allowMutations {
			continue
		}
		tmpl, ok := buildCallTemplate(app.Name, op, base)
		if !ok {
			continue
		}
		tags := []string{}
		if op.Annotations.ReadOnly {
			tags = append(tags, "read-only")
		} else {
			tags = append(tags, "mutating")
		}
		if !op.Annotations.OpenWorld {
			tags = append(tags, "local")
		}
		manual.Tools = append(manual.Tools, Tool{
			Name:             op.ID,
			Description:      op.Summary,
			Inputs:           op.InputSchema,
			Outputs:          op.OutputSchema,
			Tags:             tags,
			ToolCallTemplate: tmpl,
		})
	}
	raw, err := json.Marshal(manual, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal UTCP manual", err)
	}
	return append(raw, '\n'), nil
}

// Handler returns an http.Handler serving the static UTCP manual JSON for
// GET /.well-known/utcp.
func Handler(app *uai.App, baseURL string, allowMutations bool) (http.Handler, error) {
	raw, err := GenerateManual(app, baseURL, allowMutations)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}), nil
}

func buildCallTemplate(appName string, op *uai.Operation, baseURL string) (CallTemplate, bool) {
	if op.HTTPPath != "" && baseURL != "" {
		tmpl := CallTemplate{
			Name:             appName,
			CallTemplateType: "http",
			HTTPMethod:       op.HTTPMethod,
			URL:              baseURL + op.HTTPPath,
			Headers:          map[string]string{"Accept": "application/json"},
		}
		if op.HTTPMethod != http.MethodGet && op.HTTPMethod != http.MethodHead {
			tmpl.ContentType = "application/json"
			tmpl.Headers["Content-Type"] = "application/json"
		}
		return tmpl, true
	}
	if len(op.CLIPath) > 0 {
		cmd := appName + " " + strings.Join(op.CLIPath, " ")
		return CallTemplate{
			Name:             appName,
			CallTemplateType: "cli",
			Commands:         []CommandStep{{Command: cmd}},
		}, true
	}
	return CallTemplate{}, false
}
