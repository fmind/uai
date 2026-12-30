// Command portal demonstrates a LocalOnly UAI adapter wrapping a private
// JSON web portal (modeled after an URSSAF-style declarations & attestations
// portal) without browser computer use: human authenticates once via
// `auth login --cookie-stdin`, sessions persist 0600 via os.Root, reads call
// private JSON XHR endpoints directly over SSRF-pinned httpclient with
// CookieJar, PDF attestations download into os.Root, and network HTTP surfaces
// are refused fail-closed.
package main

import (
	"context"
	"embed"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

type listDeclarationsIn struct {
	Year  int `json:"year,omitzero" jsonschema:"Filter declarations by calendar year" uai:"min=2000;max=2100"`
	Limit int `json:"limit,omitzero" jsonschema:"Maximum items to return" uai:"min=1;max=50;default=10"`
}

type declaration struct {
	Period      string `json:"period"`
	Status      string `json:"status"`
	DueDate     string `json:"due_date"`
	TurnoverEUR int    `json:"turnover_eur"`
}

type downloadAttestationIn struct {
	ID     string `json:"id" jsonschema:"Attestation identifier" uai:"minlen=3;maxlen=64;pattern=^[A-Za-z0-9_-]+$"`
	Output string `json:"output" jsonschema:"PDF filename inside the confined downloads directory" uai:"minlen=5;maxlen=128;pattern=^[A-Za-z0-9][A-Za-z0-9._-]*\\.pdf$"`
}

type prepareDeclarationIn struct {
	Period      string `json:"period" jsonschema:"Declaration period (e.g. 2026-Q4)" uai:"pattern=^[0-9]{4}-Q[1-4]$"`
	TurnoverEUR int    `json:"turnover_eur" jsonschema:"Declared revenue in whole EUR" uai:"min=0;max=200000"`
}

type prepareDeclarationOut struct {
	Period               string `json:"period"`
	TurnoverEUR          int    `json:"turnover_eur"`
	EstimatedDueEUR      int    `json:"estimated_due_eur"`
	ReadyForConfirmation bool   `json:"ready_for_confirmation"`
}

func buildApp(baseURL, downloadDir string, store *auth.SessionStore, allowLoopback bool) (*uai.App, error) {
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(cleanBase)
	if err != nil || u.Hostname() == "" {
		return nil, uai.UsageError("invalid portal base URL")
	}
	authn, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:        store,
		AppName:      "portal",
		AllowedHosts: []string{u.Hostname()},
	})
	if err != nil {
		return nil, err
	}
	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowLoopback:     allowLoopback,
		AllowInsecureHTTP: allowLoopback,
		EnableCookieJar:   true,
		MaxRedirects:      8,
		Authenticator:     authn,
		UserAgent:         "uai-portal-example/0.2.0",
	})
	if err != nil {
		return nil, err
	}

	app := uai.NewApp("portal", "0.2.0", "Read-only LocalOnly web portal adapter using private JSON endpoints")
	app.LocalOnly = true
	app.SkillFS = skillFS
	app.Groups = map[string]string{
		"declarations": "Inspect declarations and prepare verified drafts",
		"attestations": "Download official PDF attestations safely",
	}

	uai.MustHandleRead(app, uai.OpSpec[listDeclarationsIn, uai.Page[declaration]]{
		ID:             "declarations.list",
		Summary:        "List portal declarations via private JSON endpoint",
		SupportsFields: true,
		KeepRequired:   []string{"period"},
	}, func(ctx context.Context, in listDeclarationsIn) (uai.Page[declaration], error) {
		var wire struct {
			Items []declaration `json:"items"`
		}
		reqURL := cleanBase + "/api/v1/declarations"
		if in.Year > 0 {
			reqURL += fmt.Sprintf("?year=%d", in.Year)
		}
		if _, err := hc.GetJSON(ctx, reqURL, nil, &wire); err != nil {
			return uai.Page[declaration]{}, err
		}
		items := wire.Items
		if items == nil {
			items = []declaration{}
		}
		truncated := len(items) > in.Limit
		if truncated {
			items = items[:in.Limit]
		}
		return uai.Page[declaration]{Items: items, Limit: in.Limit, Truncated: truncated}, nil
	})

	uai.MustHandleWrite(app, uai.OpSpec[downloadAttestationIn, uai.DownloadReceipt]{
		ID:          "attestations.download",
		Summary:     "Download a portal attestation PDF safely via os.Root (0600, no overwrite)",
		Annotations: uai.Mutating(),
		DryRun: func(_ context.Context, in downloadAttestationIn) (uai.DryRunResult, error) {
			return uai.DryRunResult{
				DryRun: true,
				PlannedActions: []uai.DryRunAction{{
					Action:  "DOWNLOAD_PDF",
					Target:  in.Output,
					Summary: fmt.Sprintf("Download attestation %s into confined downloads directory as %s", in.ID, in.Output),
				}},
			}, nil
		},
	}, func(ctx context.Context, in downloadAttestationIn) (uai.DownloadReceipt, error) {
		reqURL := cleanBase + "/api/v1/attestations/" + url.PathEscape(in.ID) + "/pdf"
		return hc.Download(ctx, reqURL, map[string]string{"Accept": "application/pdf"}, downloadDir, in.Output, 10<<20, false)
	})

	uai.MustHandleWrite(app, uai.OpSpec[prepareDeclarationIn, prepareDeclarationOut]{
		ID:          "declarations.prepare",
		Summary:     "Prepare a draft declaration and preview estimated contributions without filing",
		Annotations: uai.Mutating().AsIdempotent(),
		DryRun: func(_ context.Context, in prepareDeclarationIn) (uai.DryRunResult, error) {
			return uai.DryRunResult{
				DryRun: true,
				PlannedActions: []uai.DryRunAction{{
					Action:  "PREPARE_DRAFT",
					Target:  in.Period,
					Summary: fmt.Sprintf("Prepare draft declaration for %s (%d EUR), human confirmation required to file", in.Period, in.TurnoverEUR),
				}},
			}, nil
		},
	}, func(ctx context.Context, in prepareDeclarationIn) (prepareDeclarationOut, error) {
		var wire prepareDeclarationOut
		if _, err := hc.PostJSON(ctx, cleanBase+"/api/v1/declarations/draft", nil, in, &wire); err != nil {
			return prepareDeclarationOut{}, err
		}
		return wire, nil
	})

	return app, nil
}

func defaultDownloadDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "portal", "downloads"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", uai.IOError("resolve user home directory for downloads", err)
	}
	return filepath.Join(home, ".local", "state", "portal", "downloads"), nil
}

func main() {
	store := &auth.SessionStore{AppName: "portal"}
	dlDir, err := defaultDownloadDir()
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(uai.ExitRuntime)
	}
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(uai.ExitRuntime)
	}
	app, err := buildApp("https://portal.example.com", dlDir, store, false)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(uai.ExitRuntime)
	}
	os.Exit(surfaces.MainLocal(app, surfaces.WithAuthSurface(surfaces.AuthSurfaceOptions{
		Store:           store,
		ProviderName:    "portal-demo",
		AllowWebSession: true,
	})))
}
