package covcheck

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testModPath = "github.com/fmind/uai"

func TestShortPkg(t *testing.T) {
	t.Parallel()

	if got := shortPkg(testModPath, testModPath); got != "." {
		t.Fatalf("shortPkg(root) = %q, want %q", got, ".")
	}
	if got := shortPkg(testModPath, testModPath+"/httpclient"); got != "httpclient" {
		t.Fatalf("shortPkg(subpkg) = %q, want %q", got, "httpclient")
	}
}

func TestParseCovdataPercent(t *testing.T) {
	t.Parallel()

	raw := "github.com/fmind/uai\tcoverage: 92.5% of statements\ngithub.com/fmind/uai/logx\tcoverage: 80.0% of statements\n"
	pkgs, err := parseCovdataPercent(raw)
	if err != nil {
		t.Fatalf("parseCovdataPercent() error = %v", err)
	}
	if len(pkgs) != 2 || pkgs[0].pkg != testModPath || pkgs[0].percent != 92.5 || pkgs[1].percent != 80.0 {
		t.Fatalf("unexpected packages: %+v", pkgs)
	}
	if _, err := parseCovdataPercent("bad line"); err == nil {
		t.Fatal("expected error for malformed line")
	}
	if _, err := parseCovdataPercent("   \n"); err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestParseCovdataTotal(t *testing.T) {
	t.Parallel()

	raw := "github.com/fmind/uai/contract.go:10:\tValid\t100.0%\ntotal\t(statements)\t88.4%\n"
	got, err := parseCovdataTotal(raw)
	if err != nil {
		t.Fatalf("parseCovdataTotal() error = %v", err)
	}
	if got != 88.4 {
		t.Fatalf("parseCovdataTotal() = %.1f, want 88.4", got)
	}
	if _, err := parseCovdataTotal("bad total"); err == nil {
		t.Fatal("expected error for malformed total line")
	}
}

func TestCheckFloors(t *testing.T) {
	t.Parallel()

	cfg := Config{MinTotal: DefaultMinTotalCoverage, MinPkg: DefaultMinPackageCoverage}
	var stdout, stderr bytes.Buffer
	prod := []string{testModPath, testModPath + "/logx"}
	okPkgs := []packageCoverage{
		{pkg: testModPath, percent: 90.0},
		{pkg: testModPath + "/logx", percent: 75.0},
	}
	if err := checkFloors(testModPath, prod, okPkgs, 85.0, cfg, &stdout, &stderr); err != nil {
		t.Fatalf("checkFloors(ok) error = %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "85.0% total") {
		t.Fatalf("expected total summary in stdout, got %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	lowPkgs := []packageCoverage{
		{pkg: testModPath, percent: 60.0},
	}
	if err := checkFloors(testModPath, prod, lowPkgs, 60.0, cfg, &stdout, &stderr); err == nil {
		t.Fatal("expected coverage gate failure")
	}
	if !strings.Contains(stderr.String(), "coverage missing for package: logx") || !strings.Contains(stderr.String(), "coverage below floor") {
		t.Fatalf("unexpected stderr diagnostics: %s", stderr.String())
	}
}

func TestCollectCovDirsAndFailedOutputExtraction(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "covmeta.1"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirs, err := collectCovDirs(root)
	if err != nil {
		t.Fatalf("collectCovDirs() error = %v", err)
	}
	if len(dirs) != 1 || dirs[0] != sub {
		t.Fatalf("collectCovDirs() = %v, want [%s]", dirs, sub)
	}

	stream := `{"Action":"output","Package":"pkg/ok","Output":"ok output\n"}` + "\n" +
		`{"Action":"output","Package":"pkg/bad","Output":"FAIL boom\n"}` + "\n" +
		`{"Action":"fail","Package":"pkg/bad"}` + "\n"
	var errOut bytes.Buffer
	writeFailedTestOutput(&errOut, []byte(stream))
	if !strings.Contains(errOut.String(), "FAIL boom") || strings.Contains(errOut.String(), "ok output") {
		t.Fatalf("unexpected failed test output extraction: %q", errOut.String())
	}
}
