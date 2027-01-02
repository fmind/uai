package cliclient_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/cliclient"
)

func TestValidateBin(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{"inoreader", "data-gouv-fr", "eu_macro2", "ab"} {
		if err := cliclient.ValidateBin(ok); err != nil {
			t.Fatalf("ValidateBin(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a", "../bin", "/usr/bin/foo", "foo bar", "foo;rm", strings.Repeat("a", 65)} {
		if err := cliclient.ValidateBin(bad); err == nil {
			t.Fatalf("ValidateBin(%q) expected error, got nil", bad)
		}
	}
}

func TestBuildEnv(t *testing.T) {
	t.Parallel()

	env := cliclient.BuildEnv(map[string]string{"MY_SECRET": "val"})
	if env["MY_SECRET"] != "val" {
		t.Fatalf("expected extraEnv preserved, got %+v", env)
	}
}

func TestClassifyExit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		code       int
		stderr     string
		wantCode   uai.ErrorCode
		wantRetry  bool
		wantMsgSub string
	}{
		{uai.ExitUsage, `{"error_code":"usage_error","message":"bad flag","retryable":false}`, uai.CodeUsage, false, "bad flag"},
		{uai.ExitAuthRequired, `{"error_code":"auth_required","message":"bad token leak","hint":"run auth login","retryable":false}`, uai.CodeAuthRequired, false, "exited with status 3"},
		{uai.ExitForbidden, `{"error_code":"forbidden","message":"denied"}`, uai.CodeForbidden, false, "denied"},
		{uai.ExitNotFound, `{"error_code":"not_found","message":"missing"}`, uai.CodeNotFound, false, "missing"},
		{uai.ExitConflict, `{"error_code":"conflict","message":"dup"}`, uai.CodeConflict, false, "dup"},
		{uai.ExitRateLimited, `{"error_code":"rate_limited","message":"slow down","retry_after_ms":1500,"retryable":true}`, uai.CodeRateLimited, true, "slow down"},
		{uai.ExitUpstream, `{"error_code":"upstream_error","message":"502"}`, uai.CodeUpstream, true, "502"},
		{uai.ExitTimeout, ``, uai.CodeTimeout, true, "timed out"},
		{uai.ExitRuntime, `{"error_code":"io_error","message":"disk full"}`, uai.CodeIO, false, "disk full"},
	}
	for _, tc := range cases {
		uerr := cliclient.ClassifyExit("demo", tc.code, []byte(tc.stderr))
		if uerr.Code != tc.wantCode || uerr.Code.Retryable() != tc.wantRetry || !strings.Contains(uerr.Message, tc.wantMsgSub) {
			t.Fatalf("code=%d got=%+v wantCode=%s wantRetry=%v wantMsgSub=%q", tc.code, uerr, tc.wantCode, tc.wantRetry, tc.wantMsgSub)
		}
		if strings.Contains(strings.ToLower(uerr.Message), "token") {
			t.Fatalf("expected sensitive message scrubbed, got %q", uerr.Message)
		}
	}
}

func TestRunAndRunJSON(t *testing.T) {
	t.Parallel()

	type payload struct {
		OK int `json:"ok"`
	}
	got, err := cliclient.RunJSON[payload](t.Context(), "demo", []string{"ping"}, cliclient.Options{
		Run: func(_ context.Context, _ string, _ []string, _ map[string]string) ([]byte, error) {
			return []byte(`{"ok":42}`), nil
		},
	})
	if err != nil || got.OK != 42 {
		t.Fatalf("RunJSON failed: got=%+v err=%v", got, err)
	}

	if _, err := cliclient.RunJSON[payload](t.Context(), "demo", []string{"ping"}, cliclient.Options{
		Run: func(_ context.Context, _ string, _ []string, _ map[string]string) ([]byte, error) {
			return []byte(`not-json`), nil
		},
	}); err == nil {
		t.Fatal("expected error for invalid JSON")
	}

	_, err = cliclient.Run(t.Context(), "nonexistent-uai-bin-xyz-99", nil, cliclient.Options{})
	var uerr *uai.Error
	if !errors.As(err, &uerr) || uerr.Code != uai.CodeNotFound {
		t.Fatalf("expected CodeNotFound for missing bin, got %v", err)
	}

	// Real subprocess execution with a compiled cross-platform helper binary in PATH.
	binDir := t.TempDir()
	srcDir := t.TempDir()
	helperSrc := `package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "fail" {
		fmt.Fprintln(os.Stderr, "{\"error_code\":\"rate_limited\",\"message\":\"slow\",\"retry_after_ms\":500}")
		os.Exit(7)
	}
	fmt.Println("{\"ok\":7}")
}
`
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(helperSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fake-uai"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(binDir, binName), srcFile)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper binary failed: %v\n%s", err, out)
	}
	envPath := binDir + string(os.PathListSeparator) + os.Getenv("PATH")
	res, err := cliclient.RunJSON[payload](t.Context(), "fake-uai", []string{"ok"}, cliclient.Options{
		Timeout:  5 * time.Second,
		ExtraEnv: map[string]string{"PATH": envPath},
	})
	if err != nil || res.OK != 7 {
		t.Fatalf("real subprocess RunJSON failed: res=%+v err=%v", res, err)
	}
	_, err = cliclient.Run(t.Context(), "fake-uai", []string{"fail"}, cliclient.Options{
		Timeout:  5 * time.Second,
		ExtraEnv: map[string]string{"PATH": envPath},
	})
	if !errors.As(err, &uerr) || uerr.Code != uai.CodeRateLimited || uerr.RetryAfterMS != 500 {
		t.Fatalf("expected classified rate_limited error, got %v", err)
	}
}
