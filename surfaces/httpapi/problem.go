package httpapi

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
)

type problemDoc struct {
	Type        string           `json:"type"`
	Title       string           `json:"title"`
	Status      int              `json:"status"`
	Detail      string           `json:"detail"`
	ErrorCode   uai.ErrorCode    `json:"error_code"`
	Retryable   bool             `json:"retryable"`
	Hint        string           `json:"hint,omitzero"`
	FieldErrors []uai.FieldError `json:"field_errors,omitempty"`
}

func (s *server) wrapProblemFallback(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pw := &problemFallbackWriter{ResponseWriter: w, srv: s}
		next.ServeHTTP(pw, r)
	})
}

type problemFallbackWriter struct {
	http.ResponseWriter

	srv         *server
	intercepted bool
}

func (p *problemFallbackWriter) WriteHeader(status int) {
	ct := strings.ToLower(p.Header().Get("Content-Type"))
	if (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) && (ct == "" || strings.HasPrefix(ct, "text/plain")) {
		p.intercepted = true
		p.Header().Del("Content-Length")
		if status == http.StatusMethodNotAllowed {
			p.srv.writeProblem(p.ResponseWriter, uai.UsageError("method not allowed").WithHTTPStatus(http.StatusMethodNotAllowed))
			return
		}
		p.srv.writeProblem(p.ResponseWriter, uai.NotFoundError("route not found"))
		return
	}
	p.ResponseWriter.WriteHeader(status)
}

func (p *problemFallbackWriter) Write(b []byte) (int, error) {
	if p.intercepted {
		return len(b), nil
	}
	return p.ResponseWriter.Write(b)
}

func (p *problemFallbackWriter) Unwrap() http.ResponseWriter {
	return p.ResponseWriter
}

// WriteProblem writes a redacted RFC 9457 application/problem+json response
// for err so custom external surfaces share UAI's canonical HTTP error format.
func WriteProblem(w http.ResponseWriter, err error, logger *slog.Logger, redactor *logx.Redactor) {
	uerr := uai.NormalizeError(err)
	status := uerr.Code.HTTPStatus()
	switch {
	case uerr.HTTPStatus > 0:
		status = uerr.HTTPStatus
	case uerr.Code == uai.CodeUsage && len(uerr.FieldErrors) > 0:
		status = http.StatusUnprocessableEntity
	}
	if status >= 500 && logger != nil {
		logger.Error("api-agent server error", "status", status, "error_code", uerr.Code, "err", uerr.Cause)
	}
	var redactFn func(string) string
	if redactor != nil {
		redactFn = redactor.RedactString
	}
	env := uerr.Envelope(redactFn)
	if env.RetryAfterMS > 0 {
		secs := max(1, (env.RetryAfterMS+999)/1000)
		w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	}
	prob := problemDoc{
		Type:        "urn:uai:error:" + string(env.ErrorCode),
		Title:       http.StatusText(status),
		Status:      status,
		Detail:      env.Message,
		ErrorCode:   env.ErrorCode,
		Retryable:   env.Retryable,
		Hint:        env.Hint,
		FieldErrors: env.FieldErrors,
	}
	raw, mErr := json.Marshal(prob, json.Deterministic(true))
	if mErr != nil {
		raw = []byte(`{"status":500,"error_code":"runtime_error","detail":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

func (s *server) writeProblem(w http.ResponseWriter, err error) {
	WriteProblem(w, err, s.cfg.Logger, s.cfg.Redactor)
}

func writeOKJSON(w http.ResponseWriter, v any) {
	writeStatusJSON(w, http.StatusOK, v)
}

func writeStatusJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeRawStatusJSON(w, status, raw)
}

func writeRawStatusJSON(w http.ResponseWriter, status int, raw []byte) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n')) //nolint:gosec // G705: JSON-encoded payload with explicit application/json and X-Content-Type-Options: nosniff
}

func marshalPretty(v any) ([]byte, error) {
	raw, err := json.Marshal(v, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal JSON document", err)
	}
	return append(raw, '\n'), nil
}
