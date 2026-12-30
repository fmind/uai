package main

import (
	"bytes"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/surfaces"
	"github.com/fmind/uai/surfaces/cli"
	"github.com/fmind/uai/surfaces/uaitest"
)

func TestReadOnlyWebPortalLocalSessionWorkflow(t *testing.T) {
	t.Parallel()

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "PORTAL_SID=valid-session-99") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/declarations":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[{"period":"2026-Q3","status":"paid","due_date":"2026-10-31","turnover_eur":3800},{"period":"2026-Q4","status":"open","due_date":"2027-01-31","turnover_eur":0}]}`))
		case "/api/v1/attestations/att-2026-q3/pdf":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7\n%fake-attestation\n"))
		case "/api/v1/declarations/draft":
			var in prepareDeclarationIn
			if err := json.UnmarshalRead(r.Body, &in); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			out := prepareDeclarationOut{
				Period:               in.Period,
				TurnoverEUR:          in.TurnoverEUR,
				EstimatedDueEUR:      (in.TurnoverEUR * 25) / 100,
				ReadyForConfirmation: true,
			}
			raw, mErr := json.Marshal(out)
			if mErr != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(raw)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(portal.Close)

	store := &auth.SessionStore{Dir: t.TempDir()}
	dlDir := t.TempDir()
	app, err := buildApp(portal.URL, dlDir, store, true)
	if err != nil {
		t.Fatal(err)
	}
	authOpt := surfaces.WithAuthSurface(surfaces.AuthSurfaceOptions{
		Store:           store,
		ProviderName:    "urssaf-demo",
		AllowWebSession: true,
	})

	cfgDir := t.TempDir()
	run := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := surfaces.Execute(t.Context(), app, append([]string{"portal"}, args...), cli.IO{
			Stdin:     strings.NewReader(stdin),
			Stdout:    &out,
			Stderr:    &errBuf,
			ConfigDir: cfgDir,
		}, authOpt)
		return code, out.String(), errBuf.String()
	}

	// 1. LocalOnly app refuses HTTP api surface fail-closed.
	if code, _, _ := run("", "api", "agent"); code != uai.ExitUsage {
		t.Fatalf("expected LocalOnly app to omit api surface (exit 2), got %d", code)
	}

	// 2. Unauthenticated call fails closed with exit 3 and actionable auth login hint.
	if code, _, errOut := run("", "declarations", "list"); code != uai.ExitAuthRequired || !strings.Contains(errOut, "portal auth login") {
		t.Fatalf("expected exit 3 with login hint, got code=%d err=%s", code, errOut)
	}

	// 3. Import single-user cookie header via stdin (never CLI flags) and verify status redaction.
	if code, out, errOut := run("PORTAL_SID=valid-session-99; XSRF=abc", "auth", "login", "--cookie-stdin", "--ttl", "2h"); code != uai.ExitOK || !strings.Contains(out, `"authenticated":true`) || strings.Contains(out, "valid-session-99") {
		t.Fatalf("auth login failed or leaked cookie: code=%d out=%s err=%s", code, out, errOut)
	}

	// 4. Query private JSON declarations with --fields and trailing --pretty flag.
	if code, out, errOut := run("", "declarations", "list", "--fields", "status", "--pretty"); code != uai.ExitOK || !strings.Contains(out, `"2026-Q4"`) || strings.Contains(out, `"due_date"`) {
		t.Fatalf("declarations list failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// 5. Dry-run and confined 0600 PDF download (no path traversal or silent overwrite).
	if code, out, errOut := run("", "attestations", "download", "--id", "att-2026-q3", "--output", "q3.pdf", "--dry-run"); code != uai.ExitOK || !strings.Contains(out, `"dry_run":true`) {
		t.Fatalf("attestations download --dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := run("", "attestations", "download", "--id", "att-2026-q3", "--output", ".env"); code != uai.ExitUsage {
		t.Fatalf("expected dotfile download path rejection (exit 2), got %d", code)
	}
	if code, out, errOut := run("", "attestations", "download", "--id", "att-2026-q3", "--output", "q3.pdf"); code != uai.ExitOK || !strings.Contains(out, `"sha256":"sha256:`) {
		t.Fatalf("attestations download failed: code=%d out=%s err=%s", code, out, errOut)
	}
	info, err := os.Stat(filepath.Join(dlDir, "q3.pdf"))
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("expected 0600 attestation PDF, got %o err=%v", info.Mode().Perm(), err)
	}

	// 6. Dry-run draft preview and live draft preparation (both covered).
	if code, out, errOut := run("", "declarations", "prepare", "--period", "2026-Q4", "--turnover-eur", "4200", "--dry-run"); code != uai.ExitOK || !strings.Contains(out, `"dry_run":true`) {
		t.Fatalf("declarations prepare --dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, out, errOut := run("", "declarations", "prepare", "--period", "2026-Q4", "--turnover-eur", "4200"); code != uai.ExitOK || !strings.Contains(out, `"estimated_due_eur":1050`) {
		t.Fatalf("declarations prepare failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// 7. Pagination limit truncation must set truncated:true accurately.
	if code, out, errOut := run("", "declarations", "list", "--limit", "1"); code != uai.ExitOK || !strings.Contains(out, `"truncated":true`) {
		t.Fatalf("expected truncated:true when --limit=1 drops records: code=%d out=%s err=%s", code, out, errOut)
	}

	// 7. MCP matrix serves read-only tools + dry_run preview + embedded skill:// resource.
	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		PublicURL:        "https://portal.local",
		ToolName:         "portal_declarations_list",
		ToolArgs:         map[string]any{"fields": []string{"status"}},
		ExpectOutputText: "2026-Q4",
		SkillResourceURI: "skill://portal/SKILL.md",
	})

	// 8. Expired session fails closed with exit 3.
	rec, _, _ := store.Load("default")
	rec.ExpiresAt = time.Now().Add(-time.Minute)
	if err := store.Save("default", rec); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run("", "declarations", "list"); code != uai.ExitAuthRequired {
		t.Fatalf("expected expired session exit 3, got %d", code)
	}
}
