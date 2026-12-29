package uai_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/cli"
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
		Annotations: uai.ReadOnly(),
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
		Annotations: uai.ReadOnly(),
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
	// Intra-root symlink directory and `..` symlink traversal bypass are rejected.
	if err := os.Symlink("sub", filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	for _, badRel := range []string{"linkdir/pwn.bin", "linkdir/../pwn.bin"} {
		if _, err := uai.WriteFileConfined(dir, badRel, "application/octet-stream", strings.NewReader("x"), 1024, false); err == nil {
			t.Fatalf("expected symlink path %q to be rejected", badRel)
		}
	}

	// Register valid op and verify NO_COLOR=1 suppresses ANSI color on real --format text output (not --help).
	cleanApp := uai.NewApp("clean", "0.1.0", "Clean app")
	type pingIn struct {
		Count *int `json:"count,omitzero" uai:"enum=1|2|7;default=7"`
	}
	if err := uai.HandleRead(cleanApp, uai.OpSpec[pingIn, okOut]{
		ID:       "ping.run",
		Summary:  "Ping",
		HTTPPath: "/v1/ping",
	}, func(_ context.Context, in pingIn) (okOut, error) {
		return okOut{OK: in.Count != nil && *in.Count == 7}, nil
	}); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := cli.Execute(t.Context(), cleanApp, []string{"clean", "--format", "text", "ping", "run"}, cli.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: t.TempDir(),
		LookupEnv: func(k string) (string, bool) {
			if k == "NO_COLOR" {
				return "1", true
			}
			return "", false
		},
	}, cli.NewSurface())
	if code != uai.ExitOK || strings.Contains(out.String(), "\x1b[") || !strings.Contains(out.String(), "true") {
		t.Fatalf("runner NO_COLOR text output failed: code=%d out=%q err=%s", code, out.String(), errBuf.String())
	}

	// Mutating op with HTTPPath and HTTPMethod GET fails closed; omitted HTTPMethod on mutating op defaults to POST; negative MaxResponseBytes fails.
	badMutApp := uai.NewApp("badmut", "0.1.0", "Bad mutating GET")
	if err := uai.Handle(badMutApp, uai.OpSpec[pingIn, okOut]{
		ID:          "items.badget",
		Summary:     "Mutating GET",
		HTTPMethod:  http.MethodGet,
		HTTPPath:    "/v1/bad",
		Annotations: uai.Mutating().AsDestructive(),
	}, func(_ context.Context, _ pingIn) (okOut, error) { return okOut{OK: true}, nil }); err != nil {
		t.Fatal(err)
	}
	if err := badMutApp.Validate(); err == nil {
		t.Fatal("expected App.Validate to reject mutating operation on HTTP GET")
	}
	postDefaultApp := uai.NewApp("postdef", "0.1.0", "POST default")
	if err := uai.Handle(postDefaultApp, uai.OpSpec[pingIn, okOut]{
		ID:          "items.create",
		Summary:     "Create item",
		HTTPPath:    "/v1/items",
		Annotations: uai.Mutating(),
	}, func(_ context.Context, _ pingIn) (okOut, error) { return okOut{OK: true}, nil }); err != nil {
		t.Fatal(err)
	}
	if op, ok := postDefaultApp.Operation("items.create"); !ok || op.HTTPMethod() != http.MethodPost {
		t.Fatalf("expected mutating op with omitted HTTPMethod to default to POST, got %+v", op)
	}
	if err := uai.HandleRead(postDefaultApp, uai.OpSpec[pingIn, okOut]{
		ID:               "items.neg",
		Summary:          "Negative max bytes",
		MaxResponseBytes: -1,
	}, func(_ context.Context, _ pingIn) (okOut, error) { return okOut{OK: true}, nil }); err == nil {
		t.Fatal("expected negative MaxResponseBytes to fail registration")
	}
}

type raceSecretLookup struct{}

func (raceSecretLookup) Get(_ context.Context, _ string) (string, bool, error) {
	return "top-secret", true, nil
}

func (raceSecretLookup) Require(_ context.Context, _ string) (string, error) {
	return "top-secret", nil
}

func TestOpInvokeResponseMetaConcurrentRaceSafety(t *testing.T) {
	t.Parallel()

	type in struct{}
	type out struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("race-meta", "0.1.0", "Race safety")
	if err := uai.HandleRead(app, uai.OpSpec[in, out]{
		ID:      "items.get",
		Summary: "Concurrent secret lookup and metadata write",
	}, func(ctx context.Context, _ in) (out, error) {
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if sec := uai.SecretsFromContext(ctx); sec != nil {
					_, _, _ = sec.Get(ctx, "KEY")
				}
				uai.SetResponseMeta(ctx, uai.ResponseMeta{ETag: `"e1"`, CacheMaxAge: time.Minute})
			})
		}
		wg.Wait()
		return out{OK: true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	op, _ := app.Operation("items.get")
	ctx := uai.WithSecrets(t.Context(), raceSecretLookup{})
	res, err := op.Invoke(ctx, map[string]any{}, uai.InvokeOptions{})
	if err != nil || !res.Meta.Authenticated {
		t.Fatalf("expected Authenticated=true preserved under concurrent SetResponseMeta, meta=%+v err=%v", res.Meta, err)
	}
}
