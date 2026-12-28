package logx_test

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fmind/uai/logx"
)

func TestRedactorAndHandler(t *testing.T) {
	t.Parallel()

	r := logx.NewRedactor()
	r.Add("ab") // Too short, ignored safely.
	r.Add("secret-token-xyz")
	r.Add("secret-token-xyz") // Deduped.

	rawURL := (&url.URL{Scheme: "https", User: url.UserPassword("alice", "pw"), Host: "api.test", Path: "/x", RawQuery: "key=1"}).String()
	if got := r.RedactString("call " + rawURL + " with secret-token-xyz"); strings.Contains(got, "alice") || strings.Contains(got, "key=1") || strings.Contains(got, "secret-token-xyz") {
		t.Fatalf("RedactString leaked data: %q", got)
	}

	var buf bytes.Buffer
	logger := logx.NewLogger(&buf, logx.Options{Level: slog.LevelDebug, JSON: false, Redactor: r})
	u := &url.URL{Scheme: "https", User: url.UserPassword("bob", "pw"), Host: "example.com", Path: "/p", RawQuery: "token=99"}
	logger.WithGroup("http").With(slog.String("api_key", "raw"), slog.Any("target", u)).Info("ok", slog.Any("err", errors.New("secret-token-xyz")))

	out := buf.String()
	for _, bad := range []string{"raw", "bob:pw", "token=99", "secret-token-xyz"} {
		if strings.Contains(out, bad) {
			t.Fatalf("handler output leaked %q: %s", bad, out)
		}
	}

	// Longest-first secret sorting, http.Header redaction, url.URL by value, []byte, and unparseable URL fail-closed.
	r.Add("secret-token")
	r.Add("secret-token-xyz-longer")
	if got := r.RedactString("val=secret-token-xyz-longer"); strings.Contains(got, "longer") || strings.Contains(got, "secret-token") {
		t.Fatalf("longest-first redaction failed: %q", got)
	}
	if got := r.RedactString("bad https://host/%ZZsecret"); strings.Contains(got, "ZZsecret") {
		t.Fatalf("unparseable URL leaked raw string: %q", got)
	}
	buf.Reset()
	hdrs := http.Header{"Authorization": []string{"Bearer top-secret"}, "X-Trace": []string{"secret-token-xyz"}}
	logger.Info("kindany",
		slog.Any("hdr", hdrs),
		slog.Any("uval", *u),
		slog.Any("rawbytes", []byte("secret-token-xyz")),
		slog.Any("urlerr", &url.Error{Op: "Get", URL: rawURL}),
	)
	out = buf.String()
	for _, bad := range []string{"top-secret", "secret-token-xyz", "bob", "token=99", "alice"} {
		if strings.Contains(out, bad) {
			t.Fatalf("KindAny output leaked %q: %s", bad, out)
		}
	}
}
