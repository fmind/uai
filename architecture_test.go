package uai_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	archModulePath = "github.com/fmind/uai"
	cliFramework   = "github.com/urfave/cli/v3"
)

var (
	archSkipDirs = map[string]bool{
		".git":   true,
		"claims": true,
		"dist":   true,
		"docs":   true,
		"tmp":    true,
		"tools":  true,
	}

	cliAllowedPackages = map[string]bool{
		"cli":      true,
		"surfaces": true,
		"cmd/uai":  true,
		"uaitest":  true,
	}
)

func classifyUAILayer(rel string) (int, bool) {
	switch rel {
	case ".", "logx", "internal/safeyaml", "internal/covcheck":
		return 0, true
	case "httpclient", "internal/safefs", "manifest", "prompt", "secrets":
		return 1, true
	case "httpsec", "skill":
		return 2, true
	case "cli", "httpapi", "mcp":
		return 3, true
	case "surfaces", "cmd/uai":
		return 4, true
	case "uaitest", "examples/local", "examples/quickstart":
		return 5, true
	default:
		return 0, false
	}
}

func walkUAIProdGo(t *testing.T, mode parser.Mode, fn func(relPath, relDir string, file *ast.File)) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != "." && (archSkipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel := filepath.ToSlash(p)
		dir := filepath.ToSlash(filepath.Dir(p))
		file, parseErr := parser.ParseFile(fset, p, nil, mode)
		if parseErr != nil {
			return parseErr
		}
		fn(rel, dir, file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPackageImportDAG(t *testing.T) {
	t.Parallel()
	var violations []string
	walkUAIProdGo(t, parser.ImportsOnly, func(relPath, relDir string, file *ast.File) {
		srcLayer, ok := classifyUAILayer(relDir)
		if !ok {
			violations = append(violations, relPath+": unclassified package "+relDir)
			return
		}
		for _, imp := range file.Imports {
			raw, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				violations = append(violations, relPath+": bad import "+imp.Path.Value)
				continue
			}
			if raw == cliFramework && !cliAllowedPackages[relDir] {
				violations = append(violations, relPath+": core/protocol package must not import "+cliFramework)
				continue
			}
			var dstRel string
			switch {
			case raw == archModulePath:
				dstRel = "."
			case strings.HasPrefix(raw, archModulePath+"/"):
				dstRel = strings.TrimPrefix(raw, archModulePath+"/")
			default:
				continue
			}
			if dstRel == "internal/covcheck" && relDir != "cmd/uai" {
				violations = append(violations, relPath+": only cmd/uai may import internal/covcheck")
				continue
			}
			dstLayer, ok := classifyUAILayer(dstRel)
			if !ok {
				violations = append(violations, relPath+": unclassified import "+dstRel)
				continue
			}
			if dstLayer > srcLayer || (dstLayer == srcLayer && dstRel != relDir) {
				violations = append(violations, relPath+": forbidden layer edge "+relDir+" -> "+dstRel)
			}
		}
	})
	if len(violations) > 0 {
		t.Fatalf("architecture DAG violations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestNoOSExitOrInitInLibrary(t *testing.T) {
	t.Parallel()
	var violations []string
	walkUAIProdGo(t, 0, func(relPath, relDir string, file *ast.File) {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "init" {
				violations = append(violations, relPath+": forbidden func init()")
			}
		}
		if relDir == "cmd/uai" || strings.HasPrefix(relDir, "examples/") {
			return
		}
		osAliases := map[string]bool{}
		for _, imp := range file.Imports {
			raw, err := strconv.Unquote(imp.Path.Value)
			if err != nil || raw != "os" {
				continue
			}
			alias := "os"
			if imp.Name != nil {
				alias = imp.Name.Name
			}
			if alias != "_" && alias != "." {
				osAliases[alias] = true
			}
		}
		if len(osAliases) == 0 {
			return
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Exit" {
				return true
			}
			if ident, ok := sel.X.(*ast.Ident); ok && osAliases[ident.Name] {
				violations = append(violations, relPath+": forbidden "+ident.Name+".Exit call")
			}
			return true
		})
	})
	if len(violations) > 0 {
		t.Fatalf("policy violations:\n%s", strings.Join(violations, "\n"))
	}
}
