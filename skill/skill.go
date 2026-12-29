// Package skill loads, validates, serves, archives, and safely exports an
// embedded Agent Skills bundle (skills/<slug>/SKILL.md + references/assets/scripts)
// following agentskills.io and Agent Skills Discovery RFC v0.2.0.
package skill

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/safeyaml"
)

// Skill size, line, and schema constants.
const (
	MaxSkillMDBytes     = 16 << 10
	MaxSkillMDLines     = 250
	MaxFileBytes        = 64 << 10
	MaxTotalBytes       = 256 << 10
	DiscoverySchemaV020 = "https://schemas.agentskills.io/discovery/0.2.0/schema.json"
)

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	mdLinkRe   = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)
	rootSubdir = "skills"
)

// Frontmatter represents the YAML frontmatter of SKILL.md.
type Frontmatter struct {
	Name          string            `yaml:"name" json:"name"`
	Description   string            `yaml:"description" json:"description"`
	License       string            `yaml:"license,omitempty" json:"license,omitzero"`
	Compatibility string            `yaml:"compatibility,omitempty" json:"compatibility,omitzero"`
	Metadata      map[string]string `yaml:"metadata,omitempty" json:"metadata,omitempty"`
}

// FileEntry holds one validated embedded file inside skills/<slug>/.
type FileEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Content []byte `json:"-"`
}

// Bundle is a validated single-skill package ready for CLI, MCP, and HTTP projection.
type Bundle struct {
	Slug        string
	Frontmatter Frontmatter
	SkillMD     []byte
	Files       []FileEntry
	byPath      map[string]FileEntry
	SingleFile  bool
}

// Load parses and validates skills/<slug>/ from fsys (embedded via //go:embed skills).
func Load(fsys fs.FS, slug string) (*Bundle, error) {
	if fsys == nil {
		return nil, uai.UsageError("skill filesystem must not be nil")
	}
	if !slugRe.MatchString(slug) {
		return nil, uai.UsageError("invalid skill slug: must match lowercase alphanumeric/hyphens <= 64 chars")
	}

	base, err := resolveSkillRoot(fsys, slug)
	if err != nil {
		return nil, err
	}
	subFS, err := fs.Sub(fsys, base)
	if err != nil {
		return nil, uai.IOError("open skill subtree", err)
	}

	files, err := walkSkillFiles(subFS)
	if err != nil {
		return nil, err
	}
	byPath := make(map[string]FileEntry, len(files))
	for _, f := range files {
		byPath[f.Path] = f
	}
	skillEntry, ok := byPath["SKILL.md"]
	if !ok {
		return nil, uai.UsageError("skill bundle is missing required SKILL.md")
	}
	if len(skillEntry.Content) > MaxSkillMDBytes {
		return nil, uai.UsageError(fmt.Sprintf("SKILL.md exceeds %d byte budget", MaxSkillMDBytes))
	}
	if countLines(string(skillEntry.Content)) > MaxSkillMDLines {
		return nil, uai.UsageError(fmt.Sprintf("SKILL.md exceeds %d line budget", MaxSkillMDLines))
	}

	fm, body, err := parseFrontmatter(skillEntry.Content)
	if err != nil {
		return nil, err
	}
	if err := validateFrontmatter(fm, slug); err != nil {
		return nil, err
	}
	if err := validateRelativeLinks(body, byPath); err != nil {
		return nil, err
	}

	return &Bundle{
		Slug:        slug,
		Frontmatter: fm,
		SkillMD:     slices.Clone(skillEntry.Content),
		Files:       files,
		byPath:      byPath,
		SingleFile:  len(files) == 1,
	}, nil
}

// File looks up a validated relative file path inside the skill bundle.
func (b *Bundle) File(relPath string) (FileEntry, error) {
	if !fs.ValidPath(relPath) || relPath == "." {
		return FileEntry{}, uai.UsageError("invalid skill file path")
	}
	entry, ok := b.byPath[relPath]
	if !ok {
		return FileEntry{}, uai.NotFoundError("skill file not found")
	}
	return entry, nil
}

// DeterministicArchive packs all skill files into a byte-reproducible .tar.gz
// archive and returns the archive bytes and its "sha256:<hex>" digest.
func (b *Bundle) DeterministicArchive() ([]byte, string, error) {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, "", uai.RuntimeError("create gzip writer", err)
	}
	tw := tar.NewWriter(gz)
	for _, f := range b.Files {
		hdr := &tar.Header{
			Name:     b.Slug + "/" + f.Path,
			Mode:     0o644,
			Size:     int64(len(f.Content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, "", uai.RuntimeError("write tar header", err)
		}
		if _, err := tw.Write(f.Content); err != nil {
			return nil, "", uai.RuntimeError("write tar content", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", uai.RuntimeError("close tar archive", err)
	}
	if err := gz.Close(); err != nil {
		return nil, "", uai.RuntimeError("close gzip stream", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, "sha256:" + hex.EncodeToString(sum[:]), nil
}

// DiscoveryIndex renders /.well-known/agent-skills/index.json conforming to
// Cloudflare Agent Skills Discovery RFC v0.2.0 (single-artifact model:
// type "skill-md" for single-file skills or "archive" for multi-file bundles).
func (b *Bundle) DiscoveryIndex(publicBaseURL string) ([]byte, error) {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		return nil, uai.UsageError("public base URL is required for skill discovery index")
	}
	type entry struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		Description string `json:"description"`
		URL         string `json:"url"`
		Digest      string `json:"digest"`
	}
	type indexDoc struct {
		Schema string  `json:"$schema"`
		Skills []entry `json:"skills"`
	}

	e := entry{
		Name:        b.Slug,
		Description: b.Frontmatter.Description,
	}
	if b.SingleFile {
		e.Type = "skill-md"
		e.URL = base + "/.well-known/agent-skills/" + b.Slug + "/SKILL.md"
		e.Digest = b.byPath["SKILL.md"].SHA256
	} else {
		_, digest, err := b.DeterministicArchive()
		if err != nil {
			return nil, err
		}
		e.Type = "archive"
		e.URL = base + "/.well-known/agent-skills/" + b.Slug + "/skill.tar.gz"
		e.Digest = digest
	}
	raw, err := json.Marshal(indexDoc{Schema: DiscoverySchemaV020, Skills: []entry{e}}, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal skill discovery index", err)
	}
	return append(raw, '\n'), nil
}

// Export writes all skill files into targetDir/<slug>/ using os.Root, 0644
// non-executable permissions, and O_CREATE|O_EXCL unless force is true.
func (b *Bundle) Export(targetDir string, force bool) ([]string, error) {
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return nil, uai.IOError("prepare export directory", err)
	}
	root, err := os.OpenRoot(targetDir)
	if err != nil {
		return nil, uai.IOError("open export root", err)
	}
	defer func() { _ = root.Close() }()

	written := make([]string, 0, len(b.Files))
	for _, f := range b.Files {
		rel := path.Join(b.Slug, f.Path)
		if !fs.ValidPath(rel) {
			return nil, uai.UsageError("invalid export file path")
		}
		osRel := filepath.FromSlash(rel)
		if err := rejectRootSymlinks(root, osRel); err != nil {
			return nil, err
		}
		if parent := filepath.Dir(osRel); parent != "." && parent != "" {
			if err := root.MkdirAll(parent, 0o750); err != nil {
				return nil, uai.IOError("create skill subdirectory", err)
			}
			if err := rejectRootSymlinks(root, parent); err != nil {
				return nil, err
			}
		}
		if err := writeSkillFile(root, osRel, f.Content, force); err != nil {
			return nil, err
		}
		written = append(written, rel)
	}
	return written, nil
}

// MIMETypeForPath returns a standards-compliant media type for an embedded
// skill file based on its extension.
func MIMETypeForPath(relPath string) string {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".md", ".markdown":
		return "text/markdown"
	case ".json":
		return "application/json"
	case ".yaml", ".yml":
		return "application/yaml"
	case ".toml":
		return "application/toml"
	case ".sh":
		return "text/x-shellscript"
	case ".py":
		return "text/x-python"
	case ".go":
		return "text/x-go"
	case ".sql":
		return "application/sql"
	default:
		return "text/plain"
	}
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	trimmed := strings.TrimSuffix(s, "\n")
	return strings.Count(trimmed, "\n") + 1
}

func rejectRootSymlinks(root *os.Root, relPath string) error {
	clean := filepath.Clean(relPath)
	cur := ""
	for seg := range strings.SplitSeq(filepath.ToSlash(clean), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return uai.IOError("inspect export path", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return uai.UsageError("skill export path traverses or targets a symlink")
		}
	}
	return nil
}

func writeSkillFile(root *os.Root, osRel string, content []byte, force bool) error {
	if !force {
		file, err := root.OpenFile(osRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if os.IsExist(err) {
				return uai.ConflictError("skill export target already exists; pass --force to overwrite")
			}
			return uai.IOError("create exported skill file", err)
		}
		_, wErr := file.Write(content)
		cErr := file.Close()
		if wErr != nil || cErr != nil {
			_ = root.Remove(osRel)
			return uai.IOError("write exported skill file", errors.Join(wErr, cErr))
		}
		return nil
	}
	tmpRel := filepath.Join(filepath.Dir(osRel), ".uai-tmp-"+rand.Text())
	file, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return uai.IOError("create temporary exported skill file", err)
	}
	_, wErr := file.Write(content)
	cErr := file.Close()
	if wErr != nil || cErr != nil {
		_ = root.Remove(tmpRel)
		return uai.IOError("write exported skill file", errors.Join(wErr, cErr))
	}
	if err := rejectRootSymlinks(root, osRel); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Rename(tmpRel, osRel); err != nil {
		_ = root.Remove(tmpRel)
		return uai.IOError("commit exported skill file", err)
	}
	return nil
}

func resolveSkillRoot(fsys fs.FS, slug string) (string, error) {
	candidates := []string{path.Join(rootSubdir, slug), slug}
	for _, cand := range candidates {
		if info, err := fs.Stat(fsys, cand); err == nil && info.IsDir() {
			return cand, nil
		}
	}
	return "", uai.NotFoundError("embedded skill directory skills/" + slug + " not found")
}

func walkSkillFiles(subFS fs.FS) ([]FileEntry, error) {
	var files []FileEntry
	var totalBytes int64
	err := fs.WalkDir(subFS, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		if err := validateSkillEntryPath(p, d); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := fs.ReadFile(subFS, p)
		if err != nil {
			return uai.IOError("read skill file", err)
		}
		if int64(len(data)) > MaxFileBytes {
			return uai.UsageError(fmt.Sprintf("skill file %q exceeds %d byte cap", p, MaxFileBytes))
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxTotalBytes {
			return uai.UsageError(fmt.Sprintf("skill tree exceeds %d byte total cap", MaxTotalBytes))
		}
		if bytes.IndexByte(data, 0) >= 0 {
			return uai.UsageError(fmt.Sprintf("binary content is forbidden in skill file %q", p))
		}
		if uai.HasUnsafeUnicode(string(data)) {
			return uai.UsageError(fmt.Sprintf("unsafe invisible Unicode detected in skill file %q", p))
		}
		sum := sha256.Sum256(data)
		files = append(files, FileEntry{
			Path:    p,
			Size:    int64(len(data)),
			SHA256:  "sha256:" + hex.EncodeToString(sum[:]),
			Content: data,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b FileEntry) int { return strings.Compare(a.Path, b.Path) })
	return files, nil
}

func validateSkillEntryPath(p string, d fs.DirEntry) error {
	if !fs.ValidPath(p) {
		return uai.UsageError("invalid embedded skill path")
	}
	if d.Type()&fs.ModeSymlink != 0 {
		return uai.UsageError(fmt.Sprintf("symlinks are forbidden in skill bundle (%q)", p))
	}
	for seg := range strings.SplitSeq(p, "/") {
		if strings.HasPrefix(seg, ".") || strings.HasPrefix(seg, "_") {
			return uai.UsageError(fmt.Sprintf("dotfiles and underscore files are forbidden in skill bundle (%q)", p))
		}
	}
	if !d.IsDir() {
		info, err := d.Info()
		if err == nil && info.Mode().Perm()&0o111 != 0 && !strings.HasPrefix(p, "scripts/") {
			return uai.UsageError(fmt.Sprintf("executable file outside scripts/ is forbidden (%q)", p))
		}
	}
	return nil
}

func parseFrontmatter(raw []byte) (Frontmatter, string, error) {
	text := string(raw)
	if !strings.HasPrefix(text, "---\n") {
		return Frontmatter{}, "", uai.UsageError("SKILL.md must start with YAML frontmatter")
	}
	rest := text[4:]
	fmText, body, found := strings.Cut(rest, "\n---\n")
	if !found {
		return Frontmatter{}, "", uai.UsageError("SKILL.md frontmatter is missing closing delimiter")
	}
	var fm Frontmatter
	if err := safeyaml.UnmarshalStrict([]byte(fmText), &fm); err != nil {
		return Frontmatter{}, "", uai.UsageError(fmt.Sprintf("invalid SKILL.md frontmatter: %v", err))
	}
	return fm, body, nil
}

func validateFrontmatter(fm Frontmatter, slug string) error {
	if fm.Name != slug {
		return uai.UsageError(fmt.Sprintf("SKILL.md frontmatter name %q must match slug %q", fm.Name, slug))
	}
	if strings.TrimSpace(fm.Description) == "" || len(fm.Description) > 1024 {
		return uai.UsageError("SKILL.md description must be 1..1024 bytes")
	}
	if len(fm.Compatibility) > 500 {
		return uai.UsageError("SKILL.md compatibility must be <= 500 bytes")
	}
	return nil
}

func validateRelativeLinks(body string, files map[string]FileEntry) error {
	for _, match := range mdLinkRe.FindAllStringSubmatch(body, -1) {
		target := match[1]
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") || strings.HasPrefix(target, "#") {
			continue
		}
		clean, _, _ := strings.Cut(target, "#")
		clean = strings.TrimPrefix(clean, "./")
		if !fs.ValidPath(clean) {
			return uai.UsageError(fmt.Sprintf("SKILL.md link %q escapes skill directory", target))
		}
		if _, ok := files[clean]; !ok {
			return uai.UsageError(fmt.Sprintf("SKILL.md relative link %q does not exist in skill bundle", target))
		}
	}
	return nil
}
