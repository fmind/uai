package cli_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/surfaces/cli"
)

type stubSurface struct {
	name string
	cmds []*ufcli.Command
	fn   func(rt *cli.Runtime) ([]*ufcli.Command, error)
}

func (s stubSurface) Name() string    { return s.name }
func (s stubSurface) Summary() string { return s.name }
func (s stubSurface) Commands(rt *cli.Runtime) ([]*ufcli.Command, error) {
	if s.fn != nil {
		return s.fn(rt)
	}
	return s.cmds, nil
}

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
	if code := cli.Execute(t.Context(), app, []string{"merge-demo", "api", "agent"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, s1, s2); code != uai.ExitOK {
		t.Fatalf("expected merged api agent exit 0, got %d (%s)", code, errBuf.String())
	}
	if code := cli.Execute(t.Context(), app, []string{"merge-demo", "--format", "text", "api", "native"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, s1, s2); code != uai.ExitAuthRequired {
		t.Fatalf("expected merged api native exit 3, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "merge-demo: missing key (set API_KEY)") {
		t.Fatalf("unexpected text error: %s", errBuf.String())
	}

	sigCtx, stop := cli.SignalContext()
	stop()
	if sigCtx == nil {
		t.Fatal("expected non-nil SignalContext")
	}
	rt := &cli.Runtime{App: app, Stdout: &out, Stderr: &errBuf, Redactor: logx.NewRedactor()}
	if got := cli.MapExitError(t.Context(), rt, syscall.EPIPE); got != uai.ExitOK {
		t.Fatalf("EPIPE exit = %d, want 0", got)
	}
	if got := cli.MapExitError(t.Context(), rt, errors.New("boom")); got != uai.ExitRuntime {
		t.Fatalf("generic error exit = %d, want 1", got)
	}
	if got := cli.MapExitError(t.Context(), rt, ufcli.Exit("bad arg", uai.ExitUsage)); got != uai.ExitUsage {
		t.Fatalf("ExitCoder(2) = %d, want 2", got)
	}

	badApp := uai.NewApp("", "", "")
	if code := cli.Execute(t.Context(), badApp, []string{"bad"}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != uai.ExitRuntime {
		t.Fatalf("expected exit 1 for invalid app, got %d", code)
	}
	if code := cli.Execute(t.Context(), nil, []string{"nil"}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != uai.ExitRuntime {
		t.Fatalf("expected exit 1 for nil app, got %d", code)
	}
}

func TestConfigDefaultsColorTextAndServerLogging(t *testing.T) {
	t.Parallel()

	app := uai.NewApp("cfg-demo", "0.1.0", "Config defaults test")
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte("format: text\nlog_level: info\ntimeout: 5s\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		gotFormatText bool
		gotColor      bool
		gotTimeout    time.Duration
	)
	s := stubSurface{
		name: "demo",
		fn: func(rt *cli.Runtime) ([]*ufcli.Command, error) {
			return []*ufcli.Command{
				{
					Name: "show",
					Action: func(ctx context.Context, c *ufcli.Command) error {
						gotFormatText = rt.FormatText
						gotColor = rt.ColorEnabled
						gotTimeout = rt.DefaultTimeout
						rt.EnableServerLogging(c)
						rt.Logger.InfoContext(ctx, "server started")
						return cli.WriteOutput(rt, c, map[string]any{"items": []any{map[string]any{"id": "1"}}, "limit": 1, "truncated": true})
					},
				},
				{
					Name: "fail",
					Action: func(_ context.Context, _ *ufcli.Command) error {
						return uai.UsageError("bad\x1b[31m input", uai.FieldError{Pointer: "/q", Message: "too short"})
					},
				},
			}, nil
		},
	}

	var out, errBuf bytes.Buffer
	code := cli.Execute(t.Context(), app, []string{"cfg-demo", "show"}, cli.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: cfgDir,
		LookupEnv: func(k string) (string, bool) {
			if k == "CLICOLOR_FORCE" {
				return "1", true
			}
			return "", false
		},
	}, s)
	if code != uai.ExitOK || !gotFormatText || !gotColor || gotTimeout != 5*time.Second {
		t.Fatalf("config defaults not applied to live Runtime: code=%d text=%v color=%v timeout=%v err=%q", code, gotFormatText, gotColor, gotTimeout, errBuf.String())
	}
	if !strings.Contains(out.String(), "\x1b[1m") || !strings.Contains(out.String(), "truncated") || !strings.Contains(errBuf.String(), `"msg":"server started"`) {
		t.Fatalf("unexpected colored table or JSON server log: out=%q err=%q", out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Execute(t.Context(), app, []string{"cfg-demo", "fail"}, cli.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: cfgDir,
		LookupEnv: func(string) (string, bool) { return "", false },
	}, s)
	if code != uai.ExitUsage || strings.Contains(errBuf.String(), "\x1b[31m") || !strings.Contains(errBuf.String(), "/q: too short") {
		t.Fatalf("expected escaped text error with FieldErrors, code=%d err=%q", code, errBuf.String())
	}
}

func TestTrailingSharedFlagsAndAllPagesTruncationHalt(t *testing.T) {
	t.Parallel()

	type listIn struct {
		Cursor string `json:"cursor,omitzero"`
	}
	type item struct {
		ID   string `json:"id"`
		Body string `json:"body"`
	}

	app := uai.NewApp("pager", "0.2.0", "Pagination regression test")
	uai.MustHandleRead(app, uai.OpSpec[listIn, uai.Page[item]]{
		ID:               "items.list",
		Summary:          "List paginated items",
		CursorParam:      "cursor",
		MaxResponseBytes: 180,
	}, func(_ context.Context, in listIn) (uai.Page[item], error) {
		if in.Cursor == "" {
			return uai.Page[item]{
				Items: []item{
					{ID: "1", Body: strings.Repeat("a", 60)},
					{ID: "2", Body: strings.Repeat("b", 60)},
					{ID: "3", Body: strings.Repeat("c", 60)},
				},
				Limit:      3,
				NextCursor: "page-2",
			}, nil
		}
		return uai.Page[item]{Items: []item{{ID: "4", Body: "p2"}}, Limit: 3}, nil
	})

	// Trailing --jsonl and --no-input after subcommand parse cleanly, and mid-stream
	// byte-budget truncation halts --all-pages with exit 2 instead of silently skipping items.
	var out, errBuf bytes.Buffer
	code := cli.Execute(t.Context(), app, []string{"pager", "items", "list", "--jsonl", "--all-pages", "--no-input"}, cli.IO{
		Stdin:     strings.NewReader(""),
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: t.TempDir(),
	}, cli.NewSurface())
	if code != uai.ExitUsage || !strings.Contains(errBuf.String(), "truncated to byte budget") || strings.Contains(out.String(), `"id":"4"`) {
		t.Fatalf("expected --all-pages to halt on byte truncation without jumping to page-2: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestLeafFlagsEnvPrecedenceCollisionsSecretStdinAndOpTimeout(t *testing.T) {
	t.Setenv("FLAGAPP_FORMAT", "text")

	type domainIn struct {
		Format  string `json:"format,omitzero"`
		Timeout int    `json:"timeout,omitzero"`
	}
	type domainOut struct {
		Format  string `json:"format"`
		Timeout int    `json:"timeout"`
	}
	app := uai.NewApp("flagapp", "0.2.0", "Flag edge tests")
	uai.MustHandleRead(app, uai.OpSpec[domainIn, domainOut]{
		ID:      "items.show",
		Summary: "Show item with colliding domain fields",
	}, func(_ context.Context, in domainIn) (domainOut, error) {
		return domainOut(in), nil
	})
	type slowIn struct{}
	type slowOut struct {
		OK bool `json:"ok"`
	}
	uai.MustHandleRead(app, uai.OpSpec[slowIn, slowOut]{
		ID:      "items.slow",
		Summary: "Operation with tight 40ms op timeout",
		Timeout: 40 * time.Millisecond,
	}, func(ctx context.Context, _ slowIn) (slowOut, error) {
		select {
		case <-ctx.Done():
			return slowOut{}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
			return slowOut{OK: true}, nil
		}
	})

	run := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := cli.Execute(t.Context(), app, append([]string{"flagapp"}, args...), cli.IO{
			Stdin:     strings.NewReader(stdin),
			Stdout:    &out,
			Stderr:    &errBuf,
			ConfigDir: t.TempDir(),
		}, cli.NewSurface())
		return code, out.String(), errBuf.String()
	}

	// 1. Explicit root --format json MUST beat FLAGAPP_FORMAT=text env var!
	if code, out, errOut := run("", "--format", "json", "items", "show", "--arg-format", "csv", "--arg-timeout", "7"); code != uai.ExitOK || !strings.Contains(out, `{"format":"csv","timeout":7}`) {
		t.Fatalf("expected root --format json + --arg-format/--arg-timeout to work cleanly: code=%d out=%s err=%s", code, out, errOut)
	}

	// 2. Trailing --secret-stdin combined with --input - fails closed with exit 2.
	if code, _, errOut := run(`{"format":"csv"}`, "items", "show", "--input", "-", "--secret-stdin", "API_KEY"); code != uai.ExitUsage || !strings.Contains(errOut, "--secret-stdin") {
		t.Fatalf("expected trailing --secret-stdin + --input - to fail exit 2: code=%d err=%s", code, errOut)
	}

	// 3. Unset --timeout preserves custom OpSpec.Timeout (40ms -> exit 124) instead of overriding with 30s.
	if code, _, errOut := run("", "items", "slow"); code != uai.ExitTimeout {
		t.Fatalf("expected custom 40ms OpSpec.Timeout to fire (exit 124), got code=%d err=%s", code, errOut)
	}
}
