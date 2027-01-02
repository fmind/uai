// Package cliclient executes Universal Agent Interface (UAI) CLI binaries from
// Go hosts with an allowlisted environment, bounded stdout/stderr reads, JSON
// decoding, and canonical UAI exit-code and ErrorEnvelope classification.
package cliclient

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fmind/uai"
)

// Default execution bounds for one UAI CLI subprocess invocation.
const (
	DefaultTimeout     = 30 * time.Second
	DefaultMaxBytes    = 4 << 20
	DefaultStderrLimit = 64 << 10
)

var defaultAllowedEnv = []string{
	"PATH",
	"HOME",
	"XDG_CONFIG_HOME",
	"XDG_STATE_HOME",
	"XDG_DATA_HOME",
	"MISE_DATA_DIR",
	"MISE_CONFIG_DIR",
	"MISE_CACHE_DIR",
	"TZ",
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
}

// RunFunc executes a UAI CLI binary and returns its raw stdout JSON bytes.
// Tests inject a deterministic double while production runs a bounded subprocess.
type RunFunc func(ctx context.Context, bin string, args []string, extraEnv map[string]string) ([]byte, error)

// Options configures a UAI CLI subprocess invocation.
type Options struct {
	Timeout     time.Duration
	MaxBytes    int64
	StderrLimit int64
	ExtraEnv    map[string]string
	AllowedEnv  []string
	LookupEnv   func(string) (string, bool)
	Run         RunFunc
}

// ValidateBin verifies bin is a bounded bare executable name (2..64 ASCII
// letters, digits, '-' or '_'), rejecting path separators or shell tokens.
func ValidateBin(bin string) error {
	if len(bin) < 2 || len(bin) > 64 {
		return uai.UsageError("invalid UAI binary name")
	}
	for i := range len(bin) {
		b := bin[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
		if !ok {
			return uai.UsageError("invalid UAI binary name")
		}
	}
	return nil
}

// BuildEnv constructs a minimal allowlisted environment map from the current
// process (or lookup when non-nil) plus extraEnv overrides.
func BuildEnv(extraEnv map[string]string) map[string]string {
	return buildEnvWith(defaultAllowedEnv, os.LookupEnv, extraEnv)
}

func buildEnvWith(allowed []string, lookup func(string) (string, bool), extraEnv map[string]string) map[string]string {
	if len(allowed) == 0 {
		allowed = defaultAllowedEnv
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	env := make(map[string]string, len(allowed)+len(extraEnv))
	for _, key := range allowed {
		if val, ok := lookup(key); ok && val != "" {
			env[key] = val
		}
	}
	maps.Copy(env, extraEnv)
	return env
}

// ClassifyExit maps a UAI binary's semantic exit code and optional JSON stderr
// ErrorEnvelope into a structured *uai.Error without leaking secrets.
func ClassifyExit(bin string, code int, stderr []byte) *uai.Error {
	var env uai.ErrorEnvelope
	_ = json.Unmarshal(stderr, &env)

	msg := strings.TrimSpace(env.Message)
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "secret") || strings.Contains(lower, "token") {
		msg = ""
	}
	errCode := resolveErrorCode(code, env.ErrorCode)
	if msg == "" {
		switch errCode {
		case uai.CodeUsage:
			msg = bin + " rejected usage arguments"
		case uai.CodeTimeout:
			msg = bin + " timed out"
		default:
			msg = fmt.Sprintf("%s exited with status %d", bin, code)
		}
	}
	return &uai.Error{
		Code:         errCode,
		Message:      msg,
		Hint:         strings.TrimSpace(env.Hint),
		RetryAfterMS: env.RetryAfterMS,
		FieldErrors:  slices.Clone(env.FieldErrors),
	}
}

func resolveErrorCode(exitCode int, envCode uai.ErrorCode) uai.ErrorCode {
	switch exitCode {
	case uai.ExitUsage:
		return uai.CodeUsage
	case uai.ExitAuthRequired:
		return uai.CodeAuthRequired
	case uai.ExitForbidden:
		return uai.CodeForbidden
	case uai.ExitNotFound:
		return uai.CodeNotFound
	case uai.ExitConflict:
		return uai.CodeConflict
	case uai.ExitRateLimited:
		return uai.CodeRateLimited
	case uai.ExitUpstream:
		return uai.CodeUpstream
	case uai.ExitTimeout:
		return uai.CodeTimeout
	default:
		if envCode.Valid() {
			return envCode
		}
		return uai.CodeRuntime
	}
}

// Run executes a UAI CLI binary with an allowlisted environment and bounded
// stdout/stderr capture, returning raw stdout JSON bytes or a canonical *uai.Error.
func Run(ctx context.Context, bin string, args []string, opts Options) ([]byte, error) {
	if err := ValidateBin(bin); err != nil {
		return nil, err
	}
	if opts.Run != nil {
		return opts.Run(ctx, bin, args, opts.ExtraEnv)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	stderrLimit := opts.StderrLimit
	if stderrLimit <= 0 {
		stderrLimit = DefaultStderrLimit
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	envMap := buildEnvWith(opts.AllowedEnv, opts.LookupEnv, opts.ExtraEnv)
	binPath, err := resolveBinInPath(bin, envMap["PATH"])
	if err != nil {
		return nil, classifyStartError(bin, err)
	}

	cmd := exec.CommandContext(runCtx, binPath, args...) //nolint:gosec // bare binary name validated by ValidateBin and resolved via PATH
	cmd.Env = envSlice(envMap)
	cmd.Stdin = nil

	stdoutCap := &cappedWriter{max: maxBytes}
	stderrCap := &cappedWriter{max: stderrLimit}
	cmd.Stdout = stdoutCap
	cmd.Stderr = stderrCap

	err = cmd.Run()
	if stdoutCap.overflow {
		return nil, uai.UpstreamError(bin+" output exceeded byte limit", nil)
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, uai.RuntimeError(bin+" canceled", ctx.Err())
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, uai.TimeoutError(bin+" timed out", runCtx.Err())
		}
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			return nil, ClassifyExit(bin, exitErr.ExitCode(), stderrCap.Bytes())
		}
		return nil, classifyStartError(bin, err)
	}
	return stdoutCap.Bytes(), nil
}

// RunJSON executes a UAI CLI binary and unmarshals its stdout JSON into T.
func RunJSON[T any](ctx context.Context, bin string, args []string, opts Options) (T, error) {
	var zero T
	raw, err := Run(ctx, bin, args, opts)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, uai.UpstreamError(bin+" returned invalid JSON", err)
	}
	return out, nil
}

func resolveBinInPath(bin, pathEnv string) (string, error) {
	if pathEnv == "" {
		return exec.LookPath(bin)
	}
	names := []string{bin}
	if runtime.GOOS == "windows" {
		names = []string{bin + ".exe", bin + ".cmd", bin + ".bat", bin}
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			info, err := os.Stat(candidate)
			if err != nil || info.IsDir() {
				continue
			}
			if runtime.GOOS == "windows" || info.Mode()&0o111 != 0 {
				return candidate, nil
			}
		}
	}
	return "", exec.ErrNotFound
}

func envSlice(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

func classifyStartError(bin string, err error) *uai.Error {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
		return uai.NotFoundError(bin + " executable not found").WithCause(err)
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return uai.ForbiddenError(bin + " permission denied").WithCause(err)
	}
	return uai.IOError(bin+" could not start", err)
}

type cappedWriter struct {
	max      int64
	buf      bytes.Buffer
	overflow bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	rem := w.max - int64(w.buf.Len())
	if int64(len(p)) > rem {
		if rem > 0 {
			_, _ = w.buf.Write(p[:rem])
		}
		w.overflow = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

func (w *cappedWriter) Bytes() []byte {
	return slices.Clone(w.buf.Bytes())
}

var _ io.Writer = (*cappedWriter)(nil)
