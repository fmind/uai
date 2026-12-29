package secrets_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/secrets"
)

type stubProvider struct {
	vals map[string]string
}

func (s stubProvider) Get(_ context.Context, name string) (string, bool, error) {
	v, ok := s.vals[name]
	return v, ok, nil
}

func TestResolverPrecedenceAndBounds(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "KEY_A"), []byte("file-val\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	red := logx.NewRedactor()
	r := &secrets.Resolver{
		EnvPrefix:     "DEMO",
		SecretsDir:    dir,
		Providers:     []secrets.Provider{stubProvider{vals: map[string]string{"KEY_B": "prov-val"}}},
		Stdin:         strings.NewReader("stdin-secret-val\n"),
		AllowStdinFor: "KEY_C",
		Redactor:      red,
		LookupEnv: func(k string) (string, bool) {
			if k == "DEMO_KEY_ENV" {
				return "env-val", true
			}
			return "", false
		},
	}

	if v, err := r.Require(t.Context(), "KEY_ENV"); err != nil || v != "env-val" {
		t.Fatalf("Require(KEY_ENV) = %q, %v", v, err)
	}
	if v, err := r.Require(t.Context(), "KEY_A"); err != nil || v != "file-val" {
		t.Fatalf("Require(KEY_A) = %q, %v", v, err)
	}
	if v, err := r.Require(t.Context(), "KEY_B"); err != nil || v != "prov-val" {
		t.Fatalf("Require(KEY_B) = %q, %v", v, err)
	}
	if v, err := r.Require(t.Context(), "KEY_C"); err != nil || v != "stdin-secret-val" {
		t.Fatalf("Require(KEY_C) = %q, %v", v, err)
	}
	// Repeated and concurrent --secret-stdin lookups replay cached secret cleanly (never EOF or split bytes).
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			v, err := r.Require(t.Context(), "KEY_C")
			if err != nil || v != "stdin-secret-val" {
				t.Errorf("concurrent Require(KEY_C) = %q, %v", v, err)
			}
		})
	}
	wg.Wait()
	if _, err := r.Require(t.Context(), "MISSING"); err == nil {
		t.Fatal("expected auth_required for MISSING")
	} else if uerr, ok := errors.AsType[*uai.Error](err); !ok || uerr.Code != uai.CodeAuthRequired {
		t.Fatalf("expected auth_required, got %v", err)
	}

	// Reject oversized secret file (> 16 KiB).
	if err := os.WriteFile(filepath.Join(dir, "HUGE"), []byte(strings.Repeat("x", secrets.MaxSecretFileBytes+10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := secrets.ReadSecretFile(dir, "HUGE"); err == nil {
		t.Fatal("expected oversized secret file error")
	}
	if _, _, err := secrets.ReadSecretFile(dir, "../escape"); err == nil {
		t.Fatal("expected traversal error")
	}
}
