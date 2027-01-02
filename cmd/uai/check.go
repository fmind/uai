package main

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/safefs"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
)

const (
	defaultCheckTimeout  = 15 * time.Second
	maxManifestCheckSize = 1 << 20
)

type checkOptions struct {
	Bin           string
	Dir           string
	URL           string
	Format        string
	Timeout       time.Duration
	AllowLoopback bool
	BearerEnv     string
}

type checkItem struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitzero"`
}

type checkReport struct {
	OK      bool        `json:"ok"`
	Passed  int         `json:"passed"`
	Failed  int         `json:"failed"`
	Skipped int         `json:"skipped"`
	Checks  []checkItem `json:"checks"`
}

func (r *checkReport) pass(id, detail string) {
	r.Passed++
	r.Checks = append(r.Checks, checkItem{ID: id, Status: "pass", Detail: detail})
}

func (r *checkReport) fail(id, detail string) {
	r.Failed++
	r.Checks = append(r.Checks, checkItem{ID: id, Status: "fail", Detail: detail})
}

func (r *checkReport) skip(id, detail string) {
	r.Skipped++
	r.Checks = append(r.Checks, checkItem{ID: id, Status: "skip", Detail: detail})
}

func buildCheckCommand(stdout io.Writer) *ufcli.Command {
	return &ufcli.Command{
		Name:  "check",
		Usage: "Verify any UAI binary (--bin), repository (--dir), or HTTP endpoint (--url) in read-only black-box mode",
		Flags: []ufcli.Flag{
			&ufcli.StringFlag{Name: "bin", Usage: "Path to any compiled UAI binary (Go, Rust, Python, Node, etc.)"},
			&ufcli.StringFlag{Name: "dir", Usage: "Path to a UAI repository directory containing manifests, skills/, or prompts/"},
			&ufcli.StringFlag{Name: "url", Usage: "Base URL of a running UAI api-agent server (HTTPS required unless --allow-loopback)"},
			&ufcli.StringFlag{Name: "format", Value: "json", Usage: "Report format: json (default) or text"},
			&ufcli.DurationFlag{Name: "timeout", Value: defaultCheckTimeout, Usage: "Overall conformance check timeout"},
			&ufcli.BoolFlag{Name: "allow-loopback", Usage: "Allow http://127.0.0.1 or localhost URLs on --url"},
			&ufcli.StringFlag{Name: "bearer-env", Usage: "Environment variable name holding an optional Bearer token for --url"},
		},
		Action: func(ctx context.Context, c *ufcli.Command) error {
			opts := checkOptions{
				Bin:           strings.TrimSpace(c.String("bin")),
				Dir:           strings.TrimSpace(c.String("dir")),
				URL:           strings.TrimSpace(c.String("url")),
				Format:        strings.ToLower(strings.TrimSpace(c.String("format"))),
				Timeout:       c.Duration("timeout"),
				AllowLoopback: c.Bool("allow-loopback"),
				BearerEnv:     strings.TrimSpace(c.String("bearer-env")),
			}
			if opts.Bin == "" && opts.Dir == "" && opts.URL == "" {
				return uai.UsageError("uai check requires at least one of --bin, --dir, or --url")
			}
			if opts.Format != "json" && opts.Format != "text" {
				return uai.UsageError(fmt.Sprintf("invalid --format %q (expected json or text)", opts.Format))
			}
			if opts.Timeout <= 0 {
				opts.Timeout = defaultCheckTimeout
			}
			runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()

			report, err := runConformanceChecks(runCtx, opts)
			if err != nil {
				return err
			}
			if err := writeCheckReport(stdout, report, opts.Format); err != nil {
				return err
			}
			if !report.OK {
				return uai.RuntimeError(fmt.Sprintf("conformance check failed (%d failed, %d passed)", report.Failed, report.Passed), nil)
			}
			return nil
		},
	}
}

func runConformanceChecks(ctx context.Context, opts checkOptions) (checkReport, error) {
	report := checkReport{Checks: []checkItem{}}
	if opts.Bin != "" {
		if err := checkBinarySurface(ctx, opts.Bin, &report); err != nil {
			return checkReport{}, err
		}
	}
	if opts.Dir != "" {
		checkRepoDir(opts.Dir, &report)
	}
	if opts.Bin != "" && opts.Dir != "" {
		if resolved, err := exec.LookPath(opts.Bin); err == nil {
			checkBinAgainstRepoDir(ctx, resolved, opts.Dir, &report)
		}
	}
	if opts.URL != "" {
		bearer, err := resolveBearerFromEnv(opts.BearerEnv)
		if err != nil {
			return checkReport{}, err
		}
		checkHTTPURL(ctx, opts.URL, bearer, opts.AllowLoopback, false, &report)
	}
	report.OK = report.Failed == 0
	return report, nil
}

func resolveBearerFromEnv(envName string) (string, error) {
	if envName == "" {
		return "", nil
	}
	val, ok := os.LookupEnv(envName)
	if !ok || strings.TrimSpace(val) == "" {
		return "", uai.AuthError("environment variable "+envName+" is not set", "export "+envName+" before running uai check --url")
	}
	return strings.TrimSpace(val), nil
}

func checkBinarySurface(ctx context.Context, binPath string, report *checkReport) error {
	resolved, err := exec.LookPath(binPath)
	if err != nil {
		return uai.UsageError("cannot find --bin executable: " + binPath)
	}
	hasAPISurface := checkCLIBasics(ctx, resolved, report)
	checkMCPStdio(ctx, resolved, report)
	if !hasAPISurface {
		checkCLILocalOnlyRefusesAPI(ctx, resolved, report)
		report.skip("http.agent_local", "binary omits api surface (LocalOnly)")
		return nil
	}
	checkLocalHTTPServer(ctx, resolved, report)
	return nil
}

func checkCLIBasics(ctx context.Context, bin string, report *checkReport) bool {
	if code, out, errOut := execBin(ctx, bin, "--version"); code != 0 || strings.TrimSpace(out) == "" {
		report.fail("cli.version", fmt.Sprintf("expected exit 0 with version output, got code=%d err=%s", code, compactLine(errOut)))
	} else {
		report.pass("cli.version", strings.TrimSpace(out))
	}

	hasAPI := true
	hasVersionCmd := false
	hasAuthCmd := false
	if code, out, errOut := execBin(ctx, bin, "--help"); code != 0 {
		report.fail("cli.help", fmt.Sprintf("expected exit 0, got code=%d err=%s", code, compactLine(errOut)))
	} else {
		missing := missingTokens(out, []string{"schema", "mcp", "manifest"})
		if len(missing) > 0 {
			report.fail("cli.help", "missing standard UAI commands in --help: "+strings.Join(missing, ", "))
		} else {
			report.pass("cli.help", "exposes schema, mcp, and manifest")
		}
		hasAPI = hasHelpCommand(out, "api")
		hasVersionCmd = hasHelpCommand(out, "version")
		hasAuthCmd = hasHelpCommand(out, "auth")
	}

	if hasVersionCmd {
		checkCLIVersionJSON(ctx, bin, report)
	}
	if hasAuthCmd {
		checkCLIAuthStatus(ctx, bin, report)
	}

	firstOpID := checkCLISchema(ctx, bin, report)
	if firstOpID != "" {
		checkCLISchemaOp(ctx, bin, firstOpID, report)
	} else {
		report.skip("cli.schema.op", "no operations declared in schema")
	}

	checkCLIUnknownCommand(ctx, bin, report)
	return hasAPI
}

func checkCLIVersionJSON(ctx context.Context, bin string, report *checkReport) {
	code, out, errOut := execBin(ctx, bin, "version")
	if code != 0 {
		report.fail("cli.version_json", fmt.Sprintf("version exited %d: %s", code, compactLine(errOut)))
		return
	}
	var doc struct {
		Service         string `json:"service"`
		Version         string `json:"version"`
		ContractVersion string `json:"contract_version"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Service == "" || doc.Version == "" || doc.ContractVersion == "" {
		report.fail("cli.version_json", "version subcommand did not emit service, version, and contract_version JSON")
		return
	}
	report.pass("cli.version_json", fmt.Sprintf("service=%s version=%s contract=%s", doc.Service, doc.Version, doc.ContractVersion))
}

func checkCLIAuthStatus(ctx context.Context, bin string, report *checkReport) {
	isolatedDir, err := os.MkdirTemp("", "uai-check-state-*")
	if err != nil {
		report.fail("cli.auth_status", "create isolated state dir: "+err.Error())
		return
	}
	defer func() { _ = os.RemoveAll(isolatedDir) }()

	code, out, errOut := execBinWithEnv(ctx, bin, []string{"XDG_STATE_HOME=" + isolatedDir}, "auth", "status")
	if code != 0 {
		report.fail("cli.auth_status", fmt.Sprintf("auth status exited %d: %s", code, compactLine(errOut)))
		return
	}
	var doc map[string]any //allow:dynamic-map verify non-secret auth status JSON object
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		report.fail("cli.auth_status", "auth status returned invalid JSON")
		return
	}
	authVal, ok := doc["authenticated"].(bool)
	if !ok || authVal {
		report.fail("cli.auth_status", "expected authenticated=false in isolated empty state dir")
		return
	}
	report.pass("cli.auth_status", "auth status returns non-secret JSON in isolated state dir")
}

func checkCLILocalOnlyRefusesAPI(ctx context.Context, bin string, report *checkReport) {
	code, out, errOut := execBin(ctx, bin, "api", "agent")
	if code != uai.ExitUsage {
		report.fail("cli.local_only_no_api", fmt.Sprintf("expected exit 2 for api agent on LocalOnly binary, got %d", code))
		return
	}
	if strings.TrimSpace(out) != "" {
		report.fail("cli.local_only_no_api", "stdout must be empty when refusing api agent")
		return
	}
	var env uai.ErrorEnvelope
	if err := json.Unmarshal([]byte(strings.TrimSpace(errOut)), &env); err != nil || env.ErrorCode != uai.CodeUsage {
		report.fail("cli.local_only_no_api", "stderr missing canonical usage_error JSON envelope")
		return
	}
	report.pass("cli.local_only_no_api", "LocalOnly binary refuses api agent with exit 2 usage_error")
}

func hasHelpCommand(helpOutput, cmdName string) bool {
	for line := range strings.SplitSeq(helpOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == cmdName {
			return true
		}
	}
	return false
}

func checkCLISchema(ctx context.Context, bin string, report *checkReport) string {
	code, out, errOut := execBin(ctx, bin, "schema")
	if code != 0 {
		report.fail("cli.schema", fmt.Sprintf("schema exited %d: %s", code, compactLine(errOut)))
		return ""
	}
	var doc struct {
		Service    string `json:"service"`
		Version    string `json:"version"`
		Operations []struct {
			ID string `json:"id"`
		} `json:"operations"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Service == "" {
		report.fail("cli.schema", "invalid schema JSON catalog (missing service)")
		return ""
	}
	report.pass("cli.schema", fmt.Sprintf("service=%s operations=%d", doc.Service, len(doc.Operations)))
	if len(doc.Operations) > 0 {
		return doc.Operations[0].ID
	}
	return ""
}

func checkCLISchemaOp(ctx context.Context, bin, opID string, report *checkReport) {
	code, out, errOut := execBin(ctx, bin, "schema", opID)
	if code != 0 {
		report.fail("cli.schema.op", fmt.Sprintf("schema %s exited %d: %s", opID, code, compactLine(errOut)))
		return
	}
	var doc struct {
		InputSchema  jsontext.Value `json:"input_schema"`
		OutputSchema jsontext.Value `json:"output_schema"`
		ErrorSchema  jsontext.Value `json:"error_schema"`
		ExitCodes    jsontext.Value `json:"exit_codes"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		report.fail("cli.schema.op", "invalid JSON from schema "+opID)
		return
	}
	for _, field := range []struct {
		name string
		raw  jsontext.Value
	}{
		{"input_schema", doc.InputSchema},
		{"output_schema", doc.OutputSchema},
		{"error_schema", doc.ErrorSchema},
		{"exit_codes", doc.ExitCodes},
	} {
		if len(field.raw) == 0 || string(field.raw) == "null" {
			report.fail("cli.schema.op", "schema "+opID+" missing "+field.name)
			return
		}
	}
	report.pass("cli.schema.op", "verified tri-schema contract for "+opID)
}

func checkCLIUnknownCommand(ctx context.Context, bin string, report *checkReport) {
	code, out, errOut := execBin(ctx, bin, "__uai_nonexistent_cmd__")
	if code != uai.ExitUsage {
		report.fail("cli.unknown_command", fmt.Sprintf("expected semantic exit 2, got %d", code))
		return
	}
	if strings.TrimSpace(out) != "" {
		report.fail("cli.unknown_command", "stdout must be empty on usage_error")
		return
	}
	var env uai.ErrorEnvelope
	if err := json.Unmarshal([]byte(strings.TrimSpace(errOut)), &env); err != nil || env.ErrorCode != uai.CodeUsage {
		report.fail("cli.unknown_command", "stderr missing canonical usage_error JSON envelope")
		return
	}
	report.pass("cli.unknown_command", "exit 2 with redacted usage_error JSON on stderr")
}

func checkMCPStdio(ctx context.Context, bin string, report *checkReport) {
	stdioCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(stdioCtx, bin, "mcp", "stdio")
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "uai-check", Version: version}, nil)
	session, err := client.Connect(stdioCtx, &sdkmcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		report.fail("mcp.stdio", "MCP stdio handshake failed: "+err.Error())
		return
	}
	defer func() { _ = session.Close() }()

	toolsRes, err := session.ListTools(stdioCtx, nil)
	if err != nil {
		report.fail("mcp.stdio", "tools/list failed: "+err.Error())
		return
	}
	for _, tool := range toolsRes.Tools {
		if tool.Annotations == nil {
			report.fail("mcp.stdio", "tool "+tool.Name+" missing ToolAnnotations")
			return
		}
		if !tool.Annotations.ReadOnlyHint {
			report.fail("mcp.stdio", "mutating tool "+tool.Name+" exposed by default without --allow-mutations")
			return
		}
	}
	report.pass("mcp.stdio", fmt.Sprintf("handshake ok, %d read-only tool(s) with annotations", len(toolsRes.Tools)))
}

func checkRepoDir(dir string, report *checkReport) {
	found := 0
	found += checkManifestFile(dir, "plugin.json", "dir.plugin_json", manifest.VerifyPluginJSON, report)
	found += checkManifestFile(dir, "mcp.json", "dir.mcp_json", manifest.VerifyMCPJSON, report)
	found += checkManifestFile(dir, "server.json", "dir.server_json", manifest.VerifyServerJSON, report)
	found += checkRepoSkills(dir, report)
	found += checkRepoPrompts(dir, report)
	if found == 0 {
		report.fail("dir.artifacts", "no UAI manifests (plugin.json/mcp.json/server.json), skills/, or prompts/ found in "+dir)
	}
}

func checkBinAgainstRepoDir(ctx context.Context, bin, dir string, report *checkReport) {
	hasPlugin := fileExistsInDir(dir, "plugin.json")
	hasMCP := fileExistsInDir(dir, "mcp.json")
	if hasPlugin || hasMCP {
		if code, _, errOut := execBin(ctx, bin, "manifest", "check", "--dir", dir); code != 0 {
			report.fail("bin.manifest_drift", fmt.Sprintf("manifest check --dir %s exited %d: %s", dir, code, compactLine(errOut)))
		} else {
			report.pass("bin.manifest_drift", "committed manifests match binary metadata with zero drift")
		}
	} else {
		report.skip("bin.manifest_drift", "no plugin.json or mcp.json present in "+dir)
	}
	if dirExistsInDir(dir, "skills") {
		if code, _, errOut := execBin(ctx, bin, "skill", "check"); code != 0 {
			report.fail("bin.skill_check", fmt.Sprintf("skill check exited %d: %s", code, compactLine(errOut)))
		} else {
			report.pass("bin.skill_check", "embedded skill passes built-in check")
		}
	}
	if dirExistsInDir(dir, "prompts") {
		if code, _, errOut := execBin(ctx, bin, "prompt", "check"); code != 0 {
			report.fail("bin.prompt_check", fmt.Sprintf("prompt check exited %d: %s", code, compactLine(errOut)))
		} else {
			report.pass("bin.prompt_check", "embedded prompts pass built-in check")
		}
	}
}

func fileExistsInDir(dir, name string) bool {
	info, err := os.Lstat(filepath.Join(dir, name))
	return err == nil && info.Mode().IsRegular()
}

func dirExistsInDir(dir, name string) bool {
	info, err := os.Lstat(filepath.Join(dir, name))
	return err == nil && info.IsDir()
}

func checkManifestFile(dir, filename, id string, verify func([]byte) error, report *checkReport) int {
	raw, err := safefs.ReadBoundedRootFile(dir, filename, maxManifestCheckSize)
	if err != nil {
		if os.IsNotExist(err) {
			report.skip(id, filename+" not present")
			return 0
		}
		report.fail(id, "read "+filename+": "+err.Error())
		return 1
	}
	if err := verify(raw); err != nil {
		report.fail(id, err.Error())
		return 1
	}
	report.pass(id, filename+" conforms to schema and security rules")
	return 1
}

func checkRepoSkills(dir string, report *checkReport) int {
	root, err := os.OpenRoot(dir)
	if err != nil {
		report.fail("dir.skills", "open repo root: "+err.Error())
		return 1
	}
	defer func() { _ = root.Close() }()

	if info, statErr := root.Lstat("skills"); statErr != nil {
		if os.IsNotExist(statErr) {
			report.skip("dir.skills", "skills/ directory not present")
			return 0
		}
		report.fail("dir.skills", "inspect skills/: "+statErr.Error())
		return 1
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		report.fail("dir.skills", "skills/ must be a regular directory (not a symlink)")
		return 1
	}

	entries, err := os.ReadDir(filepath.Join(dir, "skills"))
	if err != nil {
		report.fail("dir.skills", "read skills/: "+err.Error())
		return 1
	}
	fsys := root.FS()
	validated := 0
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if _, err := skill.Load(fsys, e.Name()); err != nil {
			report.fail("dir.skills", "skills/"+e.Name()+": "+err.Error())
			return 1
		}
		validated++
	}
	if validated == 0 {
		report.fail("dir.skills", "skills/ contains no skill subdirectories")
		return 1
	}
	report.pass("dir.skills", fmt.Sprintf("validated %d embedded skill bundle(s)", validated))
	return 1
}

func checkRepoPrompts(dir string, report *checkReport) int {
	root, err := os.OpenRoot(dir)
	if err != nil {
		report.fail("dir.prompts", "open repo root: "+err.Error())
		return 1
	}
	defer func() { _ = root.Close() }()

	if info, statErr := root.Lstat("prompts"); statErr != nil {
		if os.IsNotExist(statErr) {
			report.skip("dir.prompts", "prompts/ directory not present")
			return 0
		}
		report.fail("dir.prompts", "inspect prompts/: "+statErr.Error())
		return 1
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		report.fail("dir.prompts", "prompts/ must be a regular directory (not a symlink)")
		return 1
	}
	cat, err := prompt.Load(root.FS())
	if err != nil {
		report.fail("dir.prompts", err.Error())
		return 1
	}
	report.pass("dir.prompts", fmt.Sprintf("validated %d prompt template(s)", len(cat.Prompts())))
	return 1
}

func execBin(ctx context.Context, bin string, args ...string) (code int, stdout, stderr string) {
	return execBinWithEnv(ctx, bin, nil, args...)
}

func execBinWithEnv(ctx context.Context, bin string, extraEnv []string, args ...string) (code int, stdout, stderr string) {
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // user-selected --bin executable for black-box conformance check
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err == nil {
		return 0, out.String(), errBuf.String()
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return exitErr.ExitCode(), out.String(), errBuf.String()
	}
	return 1, out.String(), err.Error()
}

func missingTokens(haystack string, tokens []string) []string {
	var missing []string
	for _, tok := range tokens {
		if !strings.Contains(haystack, tok) {
			missing = append(missing, tok)
		}
	}
	slices.Sort(missing)
	return missing
}

func compactLine(s string) string {
	line := strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(line) > 160 {
		return line[:160] + "..."
	}
	return line
}

func writeCheckReport(w io.Writer, report checkReport, format string) error {
	if format == "text" {
		for _, item := range report.Checks {
			if _, err := fmt.Fprintf(w, "[%s] %s: %s\n", strings.ToUpper(item.Status), item.ID, item.Detail); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintf(w, "Summary: %d passed, %d failed, %d skipped\n", report.Passed, report.Failed, report.Skipped)
		return err
	}
	raw, err := json.Marshal(report, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return uai.RuntimeError("marshal conformance report", err)
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}
