package uai

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

// DefaultMaxResponseBytes bounds serialized agent responses to 64 KiB by default.
const DefaultMaxResponseBytes = 64 << 10

// MaxResponseBytesCeiling caps caller-raised --max-bytes / ?max_bytes= overrides at 4 MiB.
const MaxResponseBytesCeiling = 4 << 20

// MaxFieldsPerRequest caps the number of fields a caller may request in --fields.
const MaxFieldsPerRequest = 64

// Page is the canonical top-level list envelope shared across SDK, CLI, MCP, and HTTP.
type Page[T any] struct {
	Items      []T            `json:"items" uai:"nonnull"`
	Limit      int            `json:"limit"`
	Truncated  bool           `json:"truncated"`
	Total      *int           `json:"total,omitzero"`
	NextCursor string         `json:"next_cursor,omitzero"`
	Meta       map[string]any `json:"meta,omitempty"` //allow:dynamic-map open-ended caller pagination metadata
	Warnings   []string       `json:"warnings,omitempty"`
}

type pageMarker interface {
	isUAIPage()
}

func (Page[T]) isUAIPage() {}

var pageMarkerType = reflect.TypeFor[pageMarker]()

func isPageType(t reflect.Type) bool {
	t = derefType(t)
	return t != nil && t.Implements(pageMarkerType)
}

func outputBudgetError(msg string) *Error {
	return &Error{
		Code:         CodeUsage,
		Message:      msg,
		OutputBudget: true,
	}
}

// EnforceByteBudget trims a Page[T] cleanly at item boundaries until compact
// deterministic JSON serialization fits within maxBytes. When truncated, it
// sets Truncated=true, clears NextCursor so callers never skip dropped items,
// and appends an actionable warning.
func EnforceByteBudget[T any](page Page[T], maxBytes int) (Page[T], error) {
	if page.Items == nil {
		page.Items = []T{}
	}
	if maxBytes <= 0 {
		return page, nil
	}
	raw, err := json.Marshal(page, json.Deterministic(true))
	if err != nil {
		return Page[T]{}, RuntimeError("marshal paged response", err)
	}
	if len(raw) <= maxBytes {
		return page, nil
	}

	out := page
	out.Truncated = true
	out.NextCursor = ""
	const warnMsg = "response truncated to byte budget; pass --fields or lower --limit"
	if !slices.Contains(out.Warnings, warnMsg) {
		out.Warnings = append(slices.Clone(out.Warnings), warnMsg)
	}

	// Binary search the largest prefix of Items that fits within maxBytes.
	lo, hi := 0, len(page.Items)
	best := -1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := out
		cand.Items = page.Items[:mid]
		b, mErr := json.Marshal(cand, json.Deterministic(true))
		if mErr != nil {
			return Page[T]{}, RuntimeError("marshal truncated page", mErr)
		}
		if len(b) <= maxBytes {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best < 0 {
		return Page[T]{}, outputBudgetError("response envelope exceeds max_bytes ceiling; raise max_bytes")
	}
	out.Items = slices.Clone(page.Items[:best])
	return out, nil
}

// EnforceMapPageByteBudget trims a generic map-encoded Page (with an "items"
// slice) at item boundaries so serialized JSON stays within maxBytes. When
// items are dropped, next_cursor is cleared so cursor loops never skip items.
func EnforceMapPageByteBudget(val any, maxBytes int) (any, error) {
	return enforceOutputByteBudget(val, true, maxBytes)
}

func enforceOutputByteBudget(val any, isPaged bool, maxBytes int) (any, error) {
	if maxBytes <= 0 {
		return val, nil
	}
	raw, err := json.Marshal(val, json.Deterministic(true))
	if err != nil {
		return nil, RuntimeError("marshal response", err)
	}
	if len(raw) <= maxBytes {
		return val, nil
	}
	if !isPaged {
		return nil, outputBudgetError("response exceeds max_bytes ceiling; pass --fields or raise --max-bytes")
	}
	obj, ok := val.(map[string]any) //allow:dynamic-map schema-less JSON AST page envelope
	if !ok {
		return nil, outputBudgetError("response exceeds max_bytes ceiling; pass --fields or raise --max-bytes")
	}
	items, ok := obj["items"].([]any)
	if !ok {
		return nil, outputBudgetError("response exceeds max_bytes ceiling; pass --fields or raise --max-bytes")
	}

	const warnMsg = "response truncated to byte budget; pass --fields or lower --limit"
	base := make(map[string]any, len(obj)+2) //allow:dynamic-map schema-less JSON AST page envelope
	maps.Copy(base, obj)
	base["truncated"] = true
	delete(base, "next_cursor")
	warnings := toStringSlice(base["warnings"])
	if !slices.Contains(warnings, warnMsg) {
		warnings = append(warnings, warnMsg)
	}
	warnAny := make([]any, len(warnings))
	for i, w := range warnings {
		warnAny[i] = w
	}
	base["warnings"] = warnAny

	lo, hi := 0, len(items)
	best := -1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		base["items"] = items[:mid]
		b, mErr := json.Marshal(base, json.Deterministic(true))
		if mErr != nil {
			return nil, RuntimeError("marshal truncated response", mErr)
		}
		if len(b) <= maxBytes {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best < 0 {
		return nil, outputBudgetError("response envelope exceeds max_bytes ceiling; raise max_bytes")
	}
	base["items"] = slices.Clone(items[:best])
	return base, nil
}

// ProjectFields projects allowlisted fields from a decoded JSON object or
// Page's items elements (preserving all top-level Page envelope keys).
func ProjectFields(val any, fields []string, allowed map[string]struct{}, alwaysKeep []string) (any, error) {
	isPaged := false
	if obj, ok := val.(map[string]any); ok { //allow:dynamic-map schema-less JSON AST object for field projection
		_, isItems := obj["items"].([]any)
		_, hasLimit := obj["limit"]
		_, hasTrunc := obj["truncated"]
		isPaged = isItems && hasLimit && hasTrunc
	}
	return projectObjectFields(val, isPaged, fields, allowed, alwaysKeep)
}

func projectObjectFields(val any, isPaged bool, fields []string, allowed map[string]struct{}, alwaysKeep []string) (any, error) {
	if len(fields) == 0 {
		return val, nil
	}
	if len(fields) > MaxFieldsPerRequest {
		return nil, UsageError(fmt.Sprintf("too many fields requested (max %d)", MaxFieldsPerRequest))
	}
	selected := make(map[string]struct{}, len(fields)+len(alwaysKeep))
	for _, k := range alwaysKeep {
		selected[k] = struct{}{}
	}
	for _, raw := range fields {
		f := strings.TrimSpace(raw)
		if f == "" {
			continue
		}
		if strings.Contains(f, ".") {
			return nil, UsageError("nested field paths are not supported", FieldError{Pointer: "/fields", Message: "top-level field names only"})
		}
		if len(allowed) > 0 {
			if _, ok := allowed[f]; !ok {
				return nil, UsageError("unknown field requested", FieldError{Pointer: "/fields", Message: "field is not in operation output schema"})
			}
		}
		selected[f] = struct{}{}
	}
	if len(selected) == 0 {
		return val, nil
	}
	obj, ok := val.(map[string]any) //allow:dynamic-map schema-less JSON AST object for field projection
	if !ok {
		return val, nil
	}
	if isPaged {
		if items, ok := obj["items"].([]any); ok {
			out := make(map[string]any, len(obj)) //allow:dynamic-map schema-less JSON AST page envelope
			maps.Copy(out, obj)
			proj := make([]any, len(items))
			for i, elem := range items {
				if m, ok := elem.(map[string]any); ok { //allow:dynamic-map schema-less JSON AST page item
					proj[i] = pickKeys(m, selected)
				} else {
					proj[i] = elem
				}
			}
			out["items"] = proj
			return out, nil
		}
	}
	return pickKeys(obj, selected), nil
}

func pickKeys(src map[string]any, keep map[string]struct{}) map[string]any { //allow:dynamic-map schema-less JSON AST field projection
	out := make(map[string]any, len(keep)) //allow:dynamic-map schema-less JSON AST field projection
	for k, v := range src {
		if _, ok := keep[k]; ok {
			out[k] = v
		}
	}
	return out
}

func toStringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return slices.Clone(x)
	case []any:
		out := make([]string, 0, len(x))
		for _, elem := range x {
			if s, ok := elem.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// DownloadReceipt is the compact JSON receipt emitted on stdout after writing
// a binary download safely via os.Root.
type DownloadReceipt struct {
	Path        string `json:"path"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	ContentType string `json:"content_type,omitzero"`
}

// WriteFileConfined writes r into relPath confined inside baseDir via os.Root,
// refusing traversal, intra-root symlinks, existing files (unless overwrite is
// true), and payloads exceeding maxBytes. Files are created with 0600 mode, and
// overwrites use atomic temp-file rename so prior files survive failed writes.
func WriteFileConfined(baseDir, relPath, contentType string, r io.Reader, maxBytes int64, overwrite bool) (DownloadReceipt, error) {
	slash := filepath.ToSlash(relPath)
	if relPath == "" || filepath.IsAbs(relPath) || !fs.ValidPath(slash) || slash == "." {
		return DownloadReceipt{}, UsageError("download path must be a clean relative path inside the target directory")
	}
	if maxBytes <= 0 {
		return DownloadReceipt{}, UsageError("maxBytes must be positive")
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return DownloadReceipt{}, IOError("open destination root", err)
	}
	defer func() { _ = root.Close() }()

	if err := rejectIntraRootSymlinks(root, slash); err != nil {
		return DownloadReceipt{}, err
	}
	osRel := filepath.FromSlash(slash)
	if parent := filepath.Dir(osRel); parent != "." && parent != "" {
		if err := root.MkdirAll(parent, 0o700); err != nil {
			return DownloadReceipt{}, IOError("create destination subdirectories", err)
		}
		if err := rejectIntraRootSymlinks(root, filepath.ToSlash(parent)); err != nil {
			return DownloadReceipt{}, err
		}
	}

	if !overwrite {
		return writeExclusiveFile(root, osRel, contentType, r, maxBytes)
	}
	return writeAtomicOverwriteFile(root, osRel, contentType, r, maxBytes)
}

func rejectIntraRootSymlinks(root *os.Root, relPath string) error {
	slash := filepath.ToSlash(relPath)
	if !fs.ValidPath(slash) || slash == "." {
		return UsageError("destination path must be a clean relative path")
	}
	cur := ""
	for seg := range strings.SplitSeq(slash, "/") {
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
			return IOError("inspect destination path", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return UsageError("destination path traverses or targets a symlink")
		}
	}
	return nil
}

func writeExclusiveFile(root *os.Root, relPath, contentType string, r io.Reader, maxBytes int64) (DownloadReceipt, error) {
	f, err := root.OpenFile(relPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return DownloadReceipt{}, ConflictError("destination file already exists; pass --force to overwrite")
		}
		return DownloadReceipt{}, IOError("create destination file", err)
	}
	written, sum, err := copyBoundedWithHash(f, r, maxBytes)
	if err != nil {
		_ = root.Remove(relPath)
		return DownloadReceipt{}, err
	}
	return DownloadReceipt{
		Path:        relPath,
		Bytes:       written,
		SHA256:      sum,
		ContentType: contentType,
	}, nil
}

func writeAtomicOverwriteFile(root *os.Root, relPath, contentType string, r io.Reader, maxBytes int64) (DownloadReceipt, error) {
	parent := filepath.Dir(relPath)
	tmpName := ".uai-tmp-" + rand.Text()
	tmpRel := tmpName
	if parent != "." && parent != "" {
		tmpRel = filepath.Join(parent, tmpName)
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return DownloadReceipt{}, IOError("create temporary destination file", err)
	}
	written, sum, err := copyBoundedWithHash(f, r, maxBytes)
	if err != nil {
		_ = root.Remove(tmpRel)
		return DownloadReceipt{}, err
	}
	if err := rejectIntraRootSymlinks(root, relPath); err != nil {
		_ = root.Remove(tmpRel)
		return DownloadReceipt{}, err
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		_ = root.Remove(tmpRel)
		return DownloadReceipt{}, IOError("commit destination file", err)
	}
	return DownloadReceipt{
		Path:        relPath,
		Bytes:       written,
		SHA256:      sum,
		ContentType: contentType,
	}, nil
}

func copyBoundedWithHash(f *os.File, r io.Reader, maxBytes int64) (int64, string, error) {
	hasher := sha256.New()
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	written, copyErr := io.Copy(io.MultiWriter(f, hasher), limited)
	var syncErr error
	if copyErr == nil && limited.N > 0 {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if copyErr != nil {
		return 0, "", IOError("write downloaded content", copyErr)
	}
	if limited.N == 0 {
		return 0, "", UpstreamError("downloaded payload exceeded maximum byte limit", nil)
	}
	if err := errors.Join(syncErr, closeErr); err != nil {
		return 0, "", IOError("flush and close destination file", err)
	}
	return written, "sha256:" + hex.EncodeToString(hasher.Sum(nil)), nil
}
