// Package covcheck runs the offline Go test suite with atomic race coverage
// across production packages, optionally verifies go-claims drift from the
// same test run, merges black-box UAI_TEST_GOCOVERDIR profiles, and enforces
// repository total and per-package coverage floors.
package covcheck

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Default coverage thresholds enforced when Config fields are zero.
const (
	DefaultMinTotalCoverage   = 80.0
	DefaultMinPackageCoverage = 70.0
)

var (
	covPctLineRe = regexp.MustCompile(`^(\S+)\s+coverage:\s+([0-9]+(?:\.[0-9]+)?)% of statements$`)
	covTotalRe   = regexp.MustCompile(`^total\s+\(statements\)\s+([0-9]+(?:\.[0-9]+)?)%$`)
)

// Config configures a covcheck execution.
type Config struct {
	MinTotal    float64
	MinPkg      float64
	CheckClaims bool
}

type packageCoverage struct {
	pkg     string
	percent float64
}

// Run executes the single-pass coverage (and optional go-claims) gate.
func Run(ctx context.Context, cfg Config, stdout, stderr io.Writer) error {
	if cfg.MinTotal <= 0 {
		cfg.MinTotal = DefaultMinTotalCoverage
	}
	if cfg.MinPkg <= 0 {
		cfg.MinPkg = DefaultMinPackageCoverage
	}
	modulePath, err := detectModulePath(ctx)
	if err != nil {
		return err
	}
	prodPkgs, err := listProductionPackages(ctx)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "uai-cover-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	unitDir := filepath.Join(tmp, "unit")
	blackboxDir := filepath.Join(tmp, "blackbox")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(blackboxDir, 0o700); err != nil {
		return err
	}
	pkgCSV := strings.Join(prodPkgs, ",")

	if err := runTestsAndClaims(ctx, pkgCSV, unitDir, blackboxDir, cfg.CheckClaims, stdout, stderr); err != nil {
		return err
	}

	unitDirs, err := collectCovDirs(unitDir)
	if err != nil {
		return err
	}
	if len(unitDirs) == 0 {
		return errors.New("unit coverage directory is empty; expected covdata files")
	}
	blackboxDirs, err := collectCovDirs(blackboxDir)
	if err != nil {
		return err
	}
	allDirs := make([]string, 0, len(unitDirs)+len(blackboxDirs))
	allDirs = append(allDirs, unitDirs...)
	allDirs = append(allDirs, blackboxDirs...)

	pkgArg := "-pkg=" + pkgCSV
	inArg := "-i=" + strings.Join(allDirs, ",")
	pctRaw, err := runGoOutput(ctx, "tool", "covdata", "percent", pkgArg, inArg)
	if err != nil {
		return err
	}
	funcRaw, err := runGoOutput(ctx, "tool", "covdata", "func", pkgArg, inArg)
	if err != nil {
		return err
	}
	pkgs, err := parseCovdataPercent(pctRaw)
	if err != nil {
		return err
	}
	total, err := parseCovdataTotal(funcRaw)
	if err != nil {
		return err
	}
	return checkFloors(modulePath, prodPkgs, pkgs, total, cfg, stdout, stderr)
}

func runTestsAndClaims(ctx context.Context, pkgCSV, unitDir, blackboxDir string, checkClaims bool, stdout, stderr io.Writer) error {
	testArgs := []string{"test"}
	if checkClaims {
		testArgs = append(testArgs, "-json")
	}
	testArgs = append(testArgs,
		"-race", "-count=1", "-shuffle=on",
		"-cover", "-covermode=atomic", "-coverpkg="+pkgCSV,
		"./...", "-args", "-test.gocoverdir="+unitDir,
	)

	testCmd := exec.CommandContext(ctx, "go", testArgs...)
	testCmd.Env = append(os.Environ(), "TZ=UTC", "UAI_TEST_GOCOVERDIR="+blackboxDir)
	testCmd.Stderr = stderr
	if !checkClaims {
		testCmd.Stdout = stdout
		if err := testCmd.Run(); err != nil {
			return fmt.Errorf("coverage test run failed: %w", err)
		}
		return nil
	}

	var jsonBuf bytes.Buffer
	testCmd.Stdout = &jsonBuf
	if err := testCmd.Run(); err != nil {
		writeFailedTestOutput(stderr, jsonBuf.Bytes())
		return fmt.Errorf("coverage test run failed: %w", err)
	}

	claimsCmd := exec.CommandContext(ctx, "go", "tool", "go-claims", "check", "-stdin")
	claimsCmd.Stdin = bytes.NewReader(jsonBuf.Bytes())
	claimsCmd.Stdout = stdout
	claimsCmd.Stderr = stderr
	claimsCmd.Env = append(os.Environ(), "TZ=UTC")
	if err := claimsCmd.Run(); err != nil {
		return fmt.Errorf("go-claims check failed: %w", err)
	}
	return nil
}

type testEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Output  string `json:"Output"`
}

func writeFailedTestOutput(w io.Writer, stream []byte) {
	failedPkgs := make(map[string]bool)
	var events []testEvent
	for line := range bytes.SplitSeq(stream, []byte("\n")) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var ev testEvent
		if err := json.Unmarshal(trimmed, &ev); err != nil {
			continue
		}
		if ev.Action == "fail" && ev.Package != "" {
			failedPkgs[ev.Package] = true
		}
		events = append(events, ev)
	}
	for _, ev := range events {
		if ev.Action == "build-output" || (ev.Action == "output" && (len(failedPkgs) == 0 || failedPkgs[ev.Package])) {
			_, _ = io.WriteString(w, ev.Output)
		}
	}
}

func shortPkg(modulePath, pkg string) string {
	if pkg == modulePath {
		return "."
	}
	return strings.TrimPrefix(pkg, modulePath+"/")
}

func runGoOutput(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // invokes the local Go toolchain with fixed binary name and discovered packages
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		if errBuf.Len() > 0 {
			return "", fmt.Errorf("go %s: %w\n%s", strings.Join(args, " "), err, strings.TrimSpace(errBuf.String()))
		}
		return "", fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return out.String(), nil
}

func detectModulePath(ctx context.Context) (string, error) {
	raw, err := runGoOutput(ctx, "list", "-m")
	if err != nil {
		return "", err
	}
	mod := strings.TrimSpace(raw)
	if mod == "" {
		return "", errors.New("could not detect Go module path via go list -m")
	}
	return mod, nil
}

func listProductionPackages(ctx context.Context) ([]string, error) {
	raw, err := runGoOutput(ctx, "list", "./...")
	if err != nil {
		return nil, err
	}
	var pkgs []string
	for line := range strings.SplitSeq(raw, "\n") {
		pkg := strings.TrimSpace(line)
		if pkg == "" || strings.HasSuffix(pkg, "/internal/covcheck") || strings.HasSuffix(pkg, "/cmd/covcheck") {
			continue
		}
		pkgs = append(pkgs, pkg)
	}
	if len(pkgs) == 0 {
		return nil, errors.New("no production packages discovered from go list")
	}
	return pkgs, nil
}

func collectCovDirs(root string) ([]string, error) {
	seen := make(map[string]bool)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		seen[filepath.Dir(p)] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	dirs := make([]string, 0, len(seen))
	for dir := range seen {
		dirs = append(dirs, dir)
	}
	slices.Sort(dirs)
	return dirs, nil
}

func parseCovdataPercent(raw string) ([]packageCoverage, error) {
	var out []packageCoverage
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		m := covPctLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			return nil, fmt.Errorf("unexpected covdata percent line: %q", trimmed)
		}
		pct, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			return nil, fmt.Errorf("invalid coverage percentage %q: %w", m[2], err)
		}
		out = append(out, packageCoverage{pkg: m[1], percent: pct})
	}
	if len(out) == 0 {
		return nil, errors.New("covdata percent returned no package coverage data")
	}
	return out, nil
}

func parseCovdataTotal(raw string) (float64, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	for _, line := range slices.Backward(lines) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		m := covTotalRe.FindStringSubmatch(trimmed)
		if m == nil {
			return 0, fmt.Errorf("unexpected covdata func total line: %q", trimmed)
		}
		return strconv.ParseFloat(m[1], 64)
	}
	return 0, errors.New("covdata func returned no total coverage line")
}

func checkFloors(modulePath string, prodPkgs []string, pkgs []packageCoverage, total float64, cfg Config, stdout, stderr io.Writer) error {
	if len(pkgs) == 0 {
		return errors.New("no package coverage entries to check")
	}
	seen := make(map[string]bool, len(pkgs))
	for _, pc := range pkgs {
		seen[pc.pkg] = true
	}
	var missing []string
	for _, pkg := range prodPkgs {
		if !seen[pkg] {
			missing = append(missing, shortPkg(modulePath, pkg))
		}
	}
	slices.Sort(missing)
	for _, name := range missing {
		_, _ = fmt.Fprintf(stderr, "coverage missing for package: %s\n", name)
	}
	lowest := pkgs[0]
	var below []packageCoverage
	for _, pc := range pkgs {
		if pc.percent < lowest.percent {
			lowest = pc
		}
		if pc.percent < cfg.MinPkg {
			below = append(below, pc)
		}
	}
	if _, err := fmt.Fprintf(stdout, "Coverage: %.1f%% total (floor: %.1f%%, min package: %.1f%%, lowest: %s %.1f%%)\n",
		total, cfg.MinTotal, cfg.MinPkg, shortPkg(modulePath, lowest.pkg), lowest.percent); err != nil {
		return err
	}
	if len(missing) == 0 && total >= cfg.MinTotal && len(below) == 0 {
		return nil
	}
	for _, pc := range below {
		_, _ = fmt.Fprintf(stderr, "coverage below floor: %s is %.1f%% (< %.1f%%)\n", shortPkg(modulePath, pc.pkg), pc.percent, cfg.MinPkg)
	}
	if total < cfg.MinTotal {
		_, _ = fmt.Fprintf(stderr, "coverage below floor: total is %.1f%% (< %.1f%%)\n", total, cfg.MinTotal)
	}
	return errors.New("coverage gate failed")
}
