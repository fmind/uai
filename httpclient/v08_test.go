package httpclient_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/fmind/uai/httpclient"
)

type rotatingAuth struct {
	token   atomic.Pointer[string]
	rotated atomic.Int32
}

func (a *rotatingAuth) Authenticate(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "Bearer "+*a.token.Load())
	return nil
}

func (a *rotatingAuth) OnUnauthorized(_ context.Context, _ *http.Request) (bool, error) {
	a.rotated.Add(1)
	fresh := "fresh-token"
	a.token.Store(&fresh)
	return true, nil
}

func TestDownload401RefreshRetryAndPostForm(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fresh-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil || r.FormValue("action") != "getmeas" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("downloaded-bytes"))
	}))
	t.Cleanup(srv.Close)

	auth := &rotatingAuth{}
	stale := "stale-token"
	auth.token.Store(&stale)

	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{"127.0.0.1"},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Authenticator:     auth,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Download refreshes on HTTP 401 and succeeds on retry.
	dir := t.TempDir()
	receipt, err := hc.Download(t.Context(), srv.URL+"/file.txt", nil, dir, "file.txt", 1024, true)
	if err != nil {
		t.Fatalf("Download 401 refresh-retry failed: %v", err)
	}
	if auth.rotated.Load() != 1 || receipt.Bytes != int64(len("downloaded-bytes")) {
		t.Fatalf("unexpected download receipt=%+v rotated=%d", receipt, auth.rotated.Load())
	}
	gotBytes, err := os.ReadFile(filepath.Join(dir, "file.txt"))
	if err != nil || string(gotBytes) != "downloaded-bytes" {
		t.Fatalf("unexpected downloaded file content: %q err=%v", string(gotBytes), err)
	}

	// 2. PostFormJSON replays form body cleanly after 401 refresh-retry.
	auth.token.Store(&stale)
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := hc.PostFormJSON(t.Context(), srv.URL+"/measure", nil, url.Values{"action": {"getmeas"}}, &out); err != nil {
		t.Fatalf("PostFormJSON 401 refresh-retry failed: %v", err)
	}
	if !out.OK || auth.rotated.Load() != 2 {
		t.Fatalf("expected PostFormJSON ok=true rotated=2, got out=%+v rotated=%d", out, auth.rotated.Load())
	}
}
