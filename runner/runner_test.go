package runner_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/runner"
)

type stubSurface struct {
	name string
	cmds []*ufcli.Command
}

func (s stubSurface) Name() string                                       { return s.name }
func (s stubSurface) Summary() string                                    { return s.name }
func (s stubSurface) Commands(*runner.Runtime) ([]*ufcli.Command, error) { return s.cmds, nil }

func TestParentGroupMergingConfigAndExitMapping(t *testing.T) {
	t.Parallel()

	app := uai.NewApp("merge-demo", "0.1.0", "Merge demo")
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte("limit: 25\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	s1 := stubSurface{
		name: "api-agent",
		cmds: []*ufcli.Command{{Name: "api", Commands: []*ufcli.Command{{Name: "agent", Action: func(_ context.Context, _ *ufcli.Command) error { return nil }}}}},
	}
	s2 := stubSurface{
		name: "api-native",
		cmds: []*ufcli.Command{{Name: "api", Commands: []*ufcli.Command{{Name: "native", Action: func(_ context.Context, _ *ufcli.Command) error { return uai.AuthError("missing key", "set API_KEY") }}}}},
	}

	var out, errBuf bytes.Buffer
	if code := runner.Execute(t.Context(), app, []string{"merge-demo", "api", "agent"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, s1, s2); code != uai.ExitOK {
		t.Fatalf("expected merged api agent exit 0, got %d (%s)", code, errBuf.String())
	}
	if code := runner.Execute(t.Context(), app, []string{"merge-demo", "--format", "text", "api", "native"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, s1, s2); code != uai.ExitAuthRequired {
		t.Fatalf("expected merged api native exit 3, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "merge-demo: missing key (set API_KEY)") {
		t.Fatalf("unexpected text error: %s", errBuf.String())
	}

	// Verify SignalContext and EPIPE / generic error mapping.
	sigCtx, stop := runner.SignalContext()
	stop()
	if sigCtx == nil {
		t.Fatal("expected non-nil SignalContext")
	}
	rt := &runner.Runtime{App: app, Stdout: &out, Stderr: &errBuf, Redactor: logx.NewRedactor()}
	if got := runner.MapExitError(t.Context(), rt, syscall.EPIPE); got != uai.ExitOK {
		t.Fatalf("EPIPE exit = %d, want 0", got)
	}
	if got := runner.MapExitError(t.Context(), rt, errors.New("boom")); got != uai.ExitRuntime {
		t.Fatalf("generic error exit = %d, want 1", got)
	}
	if got := runner.MapExitError(t.Context(), rt, ufcli.Exit("bad arg", uai.ExitUsage)); got != uai.ExitUsage {
		t.Fatalf("ExitCoder(2) = %d, want 2", got)
	}

	// Invalid app fails closed cleanly.
	badApp := uai.NewApp("", "", "")
	if code := runner.Execute(t.Context(), badApp, []string{"bad"}, runner.IO{Stdout: &out, Stderr: &errBuf}); code != uai.ExitRuntime {
		t.Fatalf("expected exit 1 for invalid app, got %d", code)
	}
}
