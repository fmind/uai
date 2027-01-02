package main

import (
	"bytes"
	"encoding/json/v2"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpapi"
)

func TestCheckCommandBinaryDirAndURL(t *testing.T) {
	t.Parallel()

	// 1. Build examples/quickstart binary and verify full black-box conformance via `uai check --bin`.
	binName := "weather"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, "../../surfaces/examples/quickstart")
	if rawOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build quickstart binary failed: %v\n%s", err, rawOut)
	}

	// Generate manifests in a temp repo directory alongside a valid skill bundle to test `--dir`.
	repoDir := t.TempDir()
	if rawOut, err := exec.CommandContext(t.Context(), binPath, "manifest", "generate", "--dir", repoDir).CombinedOutput(); err != nil {
		t.Fatalf("manifest generate failed: %v\n%s", err, rawOut)
	}
	if rawOut, err := exec.CommandContext(t.Context(), binPath, "skill", "export", "--dir", filepath.Join(repoDir, "skills")).CombinedOutput(); err != nil {
		t.Fatalf("skill export failed: %v\n%s", err, rawOut)
	}

	var out, errBuf bytes.Buffer
	code := run(t.Context(), []string{"uai", "check", "--bin", binPath, "--dir", repoDir}, &out, &errBuf)
	if code != uai.ExitOK {
		t.Fatalf("uai check --bin --dir failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var report checkReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || !report.OK || report.Failed != 0 || report.Passed < 12 {
		t.Fatalf("unexpected conformance report: err=%v report=%+v", err, report)
	}

	// Drift in a syntactically valid plugin.json fails `uai check --bin --dir`.
	driftDir := t.TempDir()
	if rawOut, err := exec.CommandContext(t.Context(), binPath, "manifest", "generate", "--dir", driftDir).CombinedOutput(); err != nil {
		t.Fatalf("manifest generate driftDir failed: %v\n%s", err, rawOut)
	}
	pluginPath := filepath.Join(driftDir, "plugin.json")
	rawPlugin, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	drifted := strings.Replace(string(rawPlugin), `"0.1.0"`, `"9.9.9"`, 1)
	if err := os.WriteFile(pluginPath, []byte(drifted), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"uai", "check", "--bin", binPath, "--dir", driftDir}, &out, &errBuf); code == uai.ExitOK || !strings.Contains(out.String(), `"bin.manifest_drift"`) {
		t.Fatalf("expected uai check --bin --dir to catch manifest drift, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Text format report succeeds on valid --dir.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"uai", "check", "--dir", repoDir, "--format", "text"}, &out, &errBuf); code != uai.ExitOK || !strings.Contains(out.String(), "[PASS]") {
		t.Fatalf("text check failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 2. Live --url conformance against an api-agent server with --allow-loopback.
	app := uai.NewApp("url-demo", "0.2.0", "URL check demo")
	h, err := httpapi.NewHandler(app, httpapi.Config{
		PublicURL: "http://127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"uai", "check", "--url", ts.URL, "--allow-loopback"}, &out, &errBuf); code != uai.ExitOK {
		t.Fatalf("uai check --url failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 3. Failure paths: empty target (exit 2), bad format (exit 2), missing binary (exit 2), empty dir (exit 1), bad manifest (exit 1).
	for _, bad := range [][]string{
		{"uai", "check"},
		{"uai", "check", "--dir", repoDir, "--format", "xml"},
		{"uai", "check", "--bin", "/nonexistent/binary"},
		{"uai", "check", "--url", ts.URL, "--allow-loopback", "--bearer-env", "UAI_MISSING_BEARER_TEST_ENV"},
		{"uai", "check", "--url", "http://example.com", "--allow-loopback"},
	} {
		out.Reset()
		errBuf.Reset()
		if c := run(t.Context(), bad, &out, &errBuf); c == uai.ExitOK {
			t.Fatalf("expected non-zero exit for %v, got 0", bad)
		}
	}

	emptyDir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	if c := run(t.Context(), []string{"uai", "check", "--dir", emptyDir}, &out, &errBuf); c != uai.ExitRuntime {
		t.Fatalf("expected exit 1 on empty --dir, got %d (%s)", c, errBuf.String())
	}

	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "plugin.json"), []byte(`{"name":"bad","hooks":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if c := run(t.Context(), []string{"uai", "check", "--dir", badDir}, &out, &errBuf); c != uai.ExitRuntime {
		t.Fatalf("expected exit 1 on unsafe plugin.json, got %d (%s)", c, errBuf.String())
	}

	// 4. LocalOnly binary (surfaces/examples/portal) skips http.agent_local cleanly instead of failing.
	portalBinName := "portal"
	if runtime.GOOS == "windows" {
		portalBinName += ".exe"
	}
	portalBinPath := filepath.Join(t.TempDir(), portalBinName)
	portalBuild := exec.CommandContext(t.Context(), "go", "build", "-o", portalBinPath, "../../surfaces/examples/portal")
	if rawOut, err := portalBuild.CombinedOutput(); err != nil {
		t.Fatalf("build portal binary failed: %v\n%s", err, rawOut)
	}
	out.Reset()
	errBuf.Reset()
	if c := run(t.Context(), []string{"uai", "check", "--bin", portalBinPath}, &out, &errBuf); c != uai.ExitOK {
		t.Fatalf("expected uai check --bin on LocalOnly portal to pass: code=%d out=%s err=%s", c, out.String(), errBuf.String())
	}
	var portalReport checkReport
	if err := json.Unmarshal(out.Bytes(), &portalReport); err != nil || !portalReport.OK || portalReport.Skipped < 1 {
		t.Fatalf("expected LocalOnly portal check to pass with http.agent_local skipped: err=%v report=%+v", err, portalReport)
	}
	for _, wantID := range []string{"cli.version_json", "cli.auth_status", "cli.local_only_no_api"} {
		if !strings.Contains(out.String(), `"`+wantID+`"`) {
			t.Fatalf("expected LocalOnly portal check report to include %s, got %s", wantID, out.String())
		}
	}
}
