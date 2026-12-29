package manifest

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
)

// UTCPManualVersion and UTCPVersion identify the emitted UTCP manual schema.
const (
	UTCPManualVersion = "1.0.0"
	UTCPVersion       = "1.0.0"
)

// UTCPManual models a deterministic UTCP JSON manual projected from uai.App.
type UTCPManual struct {
	ManualVersion string     `json:"manual_version"`
	UTCPVersion   string     `json:"utcp_version"`
	Name          string     `json:"name"`
	Version       string     `json:"version"`
	Description   string     `json:"description,omitzero"`
	Tools         []UTCPTool `json:"tools"`
}

// UTCPTool describes one UTCP-callable operation and its call template.
type UTCPTool struct {
	Name             string             `json:"name"`
	Description      string             `json:"description"`
	Inputs           *jsonschema.Schema `json:"inputs"`
	Outputs          *jsonschema.Schema `json:"outputs"`
	Tags             []string           `json:"tags,omitempty"`
	ToolCallTemplate UTCPCallTemplate   `json:"tool_call_template"`
}

// UTCPCallTemplate specifies how a UTCP client invokes an HTTP or CLI UAI tool.
type UTCPCallTemplate struct {
	Name             string            `json:"name"`
	CallTemplateType string            `json:"call_template_type"`
	HTTPMethod       string            `json:"http_method,omitzero"`
	URL              string            `json:"url,omitzero"`
	ContentType      string            `json:"content_type,omitzero"`
	Headers          map[string]string `json:"headers,omitempty"`
	Commands         []UTCPCommandStep `json:"commands,omitempty"`
}

// UTCPCommandStep represents a single CLI command step for non-HTTP local tools.
type UTCPCommandStep struct {
	Command string `json:"command"`
}

// GenerateUTCPManual deterministically builds a UTCP JSON manual from app.
// Operations with HTTPPath emit "http" templates anchored at baseURL; local
// non-HTTP operations emit "cli" templates invoking the static binary.
func GenerateUTCPManual(app *uai.App, baseURL string, allowMutations bool) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	manual := UTCPManual{
		ManualVersion: UTCPManualVersion,
		UTCPVersion:   UTCPVersion,
		Name:          app.Name,
		Version:       app.Version,
		Description:   app.Description,
		Tools:         make([]UTCPTool, 0, len(app.Operations())),
	}
	for _, op := range app.Operations() {
		ann := op.Annotations()
		if !ann.ReadOnly && !allowMutations {
			continue
		}
		tmpl, ok := buildUTCPCallTemplate(app.Name, op, base)
		if !ok {
			continue
		}
		tags := []string{}
		if ann.ReadOnly {
			tags = append(tags, "read-only")
		} else {
			tags = append(tags, "mutating")
		}
		if !ann.OpenWorld {
			tags = append(tags, "local")
		}
		manual.Tools = append(manual.Tools, UTCPTool{
			Name:             op.ID(),
			Description:      op.Summary(),
			Inputs:           op.InputSchema(),
			Outputs:          op.OutputSchema(),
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

// UTCPHandler returns an http.Handler serving the static UTCP manual JSON for
// GET /.well-known/utcp.
func UTCPHandler(app *uai.App, baseURL string, allowMutations bool) (http.Handler, error) {
	raw, err := GenerateUTCPManual(app, baseURL, allowMutations)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}), nil
}

func buildUTCPCallTemplate(appName string, op *uai.Operation, baseURL string) (UTCPCallTemplate, bool) {
	if op.HTTPPath() != "" && baseURL != "" {
		method := op.HTTPMethod()
		tmpl := UTCPCallTemplate{
			Name:             appName,
			CallTemplateType: "http",
			HTTPMethod:       method,
			URL:              baseURL + op.HTTPPath(),
			Headers:          map[string]string{"Accept": "application/json"},
		}
		if method != http.MethodGet && method != http.MethodHead {
			tmpl.ContentType = "application/json"
			tmpl.Headers["Content-Type"] = "application/json"
		}
		return tmpl, true
	}
	if cliPath := op.CLIPath(); len(cliPath) > 0 {
		cmd := appName + " " + strings.Join(cliPath, " ")
		return UTCPCallTemplate{
			Name:             appName,
			CallTemplateType: "cli",
			Commands:         []UTCPCommandStep{{Command: cmd}},
		}, true
	}
	return UTCPCallTemplate{}, false
}
