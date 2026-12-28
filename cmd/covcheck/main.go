// Command covcheck runs the offline Go test suite with atomic coverage across
// production packages, merges optional black-box UAI_TEST_GOCOVERDIR profiles,
// and enforces repository total and per-package coverage floors. Downstream
// UAI repositories can invoke it directly via `go tool covcheck`.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const (
	defaultMinTotalCoverage   = 80.0
	defaultMinPackageCoverage = 70.0
)

var (
	covPctLineRe = regexp.MustCompile(`^(\S+)\s+coverage:\s+([0-9]+(?:\.[0-9]+)?)% of statements$`)
	covTotalRe   = regexp.MustCompile(`^total\s+\(statements\)\s+([0-9]+(?:\.[0-9]+)?)%$`)
)

type packageCoverage struct {
	pkg     string
	percent float64
}

type config struct {
	minTotal float64
	minPkg   float64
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

func checkFloors(modulePath string, prodPkgs []string, pkgs []packageCoverage, total float64, cfg config, stdout, stderr io.Writer) error {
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
		if pc.percent < cfg.minPkg {
			below = append(below, pc)
		}
	}
	if _, err := fmt.Fprintf(stdout, "Coverage: %.1f%% total (floor: %.1f%%, min package: %.1f%%, lowest: %s %.1f%%)\n",
		total, cfg.minTotal, cfg.minPkg, shortPkg(modulePath, lowest.pkg), lowest.percent); err != nil {
		return err
	}
	if len(missing) == 0 && total >= cfg.minTotal && len(below) == 0 {
		return nil
	}
	for _, pc := range below {
		_, _ = fmt.Fprintf(stderr, "coverage below floor: %s is %.1f%% (< %.1f%%)\n", shortPkg(modulePath, pc.pkg), pc.percent, cfg.minPkg)
	}
	if total < cfg.minTotal {
		_, _ = fmt.Fprintf(stderr, "coverage below floor: total is %.1f%% (< %.1f%%)\n", total, cfg.minTotal)
	}
	return errors.New("coverage gate failed")
}

func run(ctx context.Context, cfg config, stdout, stderr io.Writer) error {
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

	testArgs := []string{
		"test", "-race", "-count=1", "-shuffle=on",
		"-cover", "-covermode=atomic", "-coverpkg=" + pkgCSV,
		"./...", "-args", "-test.gocoverdir=" + unitDir,
	}
	testCmd := exec.CommandContext(ctx, "go", testArgs...) //nolint:gosec // invokes the local Go toolchain with fixed binary name and discovered packages
	testCmd.Stdout = stdout
	testCmd.Stderr = stderr
	testCmd.Env = append(os.Environ(), "TZ=UTC", "UAI_TEST_GOCOVERDIR="+blackboxDir)
	if err := testCmd.Run(); err != nil {
		return fmt.Errorf("coverage test run failed: %w", err)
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

func main() {
	var cfg config
	flag.Float64Var(&cfg.minTotal, "min-total", defaultMinTotalCoverage, "Minimum total statement coverage percentage")
	flag.Float64Var(&cfg.minPkg, "min-pkg", defaultMinPackageCoverage, "Minimum per-package statement coverage percentage")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, cfg, os.Stdout, os.Stderr)
	stop()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "covcheck: %v\n", err)
		os.Exit(1)
	}
}
