package uai_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fmind/uai"
	"github.com/fmind/uai/runner"
)

func TestAdversarialCoreHardening(t *testing.T) {
	t.Parallel()

	// Recursive struct in Handle does not stack-overflow; nested slice/map secrets are rejected.
	type recFilter struct {
		Field string     `json:"field"`
		Not   *recFilter `json:"not,omitempty"`
	}
	type okOut struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("rec", "0.1.0", "Recursive schema test")
	if err := uai.Handle(app, uai.OpSpec[recFilter, okOut]{
		ID:          "filter.run",
		Summary:     "Run recursive filter",
		CLIPath:     []string{"filter", "run"},
		HTTPMethod:  http.MethodPost,
		HTTPPath:    "/v1/filter",
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, _ recFilter) (okOut, error) {
		return okOut{OK: true}, nil
	}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected clean cycle error without stack overflow, got %v", err)
	}

	type secretElem struct {
		APIKey string `json:"api_key"`
	}
	type batchSecretIn struct {
		Items []secretElem `json:"items"`
	}
	if err := uai.Handle(app, uai.OpSpec[batchSecretIn, okOut]{
		ID:          "bad.batch",
		Summary:     "Secret in slice",
		CLIPath:     []string{"bad", "batch"},
		HTTPMethod:  http.MethodPost,
		HTTPPath:    "/v1/bad",
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, _ batchSecretIn) (okOut, error) {
		return okOut{OK: true}, nil
	}); err == nil {
		t.Fatal("expected secret field inside slice element to fail registration")
	}

	// Zero-item page exceeding tiny maxBytes fails closed.
	page := uai.Page[map[string]any]{Items: []map[string]any{{"a": 1}}, Limit: 1}
	if _, err := uai.EnforceByteBudget(page, 10); err == nil {
		t.Fatal("expected tiny maxBytes below empty envelope size to fail closed")
	}
	if _, err := uai.EnforceMapPageByteBudget(map[string]any{"items": []any{map[string]any{"a": 1}}}, 10); err == nil {
		t.Fatal("expected map page tiny maxBytes to fail closed")
	}

	// WriteFileConfined enforces 0600, rejects intra-root symlinks, and atomic overwrite preserves existing file on overflow.
	dir := t.TempDir()
	rec, err := uai.WriteFileConfined(dir, "sub/data.bin", "application/octet-stream", strings.NewReader("hello"), 1024, false)
	if err != nil || rec.Bytes != 5 {
		t.Fatalf("WriteFileConfined initial write failed: %+v err=%v", rec, err)
	}
	info, err := os.Stat(filepath.Join(dir, "sub/data.bin"))
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("expected 0600 permissions, got %o err=%v", info.Mode().Perm(), err)
	}
	// Atomic overwrite failing due to maxBytes overflow MUST preserve previous contents.
	if _, err := uai.WriteFileConfined(dir, "sub/data.bin", "application/octet-stream", strings.NewReader("too-long-payload"), 5, true); err == nil {
		t.Fatal("expected overflow error on atomic overwrite")
	}
	kept, err := os.ReadFile(filepath.Join(dir, "sub/data.bin"))
	if err != nil || string(kept) != "hello" {
		t.Fatalf("existing file was corrupted on failed atomic overwrite: %q err=%v", string(kept), err)
	}
	// Successful atomic overwrite replaces file cleanly.
	if _, err := uai.WriteFileConfined(dir, "sub/data.bin", "application/octet-stream", strings.NewReader("world"), 1024, true); err != nil {
		t.Fatalf("atomic overwrite failed: %v", err)
	}
	// Intra-root symlink directory is rejected.
	if err := os.Symlink("sub", filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := uai.WriteFileConfined(dir, "linkdir/pwn.bin", "application/octet-stream", strings.NewReader("x"), 1024, false); err == nil {
		t.Fatal("expected intra-root directory symlink to be rejected")
	}

	// Register one valid op on a clean app so runner.Execute validates app cleanly and honors NO_COLOR / --color flags.
	cleanApp := uai.NewApp("clean", "0.1.0", "Clean app")
	type pingIn struct{}
	if err := uai.Handle(cleanApp, uai.OpSpec[pingIn, okOut]{
		ID:          "ping.run",
		Summary:     "Ping",
		CLIPath:     []string{"ping", "run"},
		HTTPMethod:  http.MethodGet,
		HTTPPath:    "/v1/ping",
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, _ pingIn) (okOut, error) {
		return okOut{OK: true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := runner.Execute(t.Context(), cleanApp, []string{"clean", "--format", "text", "--color", "never", "--help"}, runner.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: t.TempDir(),
		LookupEnv: func(k string) (string, bool) {
			if k == "NO_COLOR" {
				return "1", true
			}
			return "", false
		},
	})
	if code != uai.ExitOK {
		t.Fatalf("runner color check failed: %d err=%s", code, errBuf.String())
	}
}
