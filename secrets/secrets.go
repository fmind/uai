// Package secrets resolves credentials safely from environment variables,
// TOCTOU-checked 0600 XDG secret files, pluggable SecretProvider hooks, or
// explicit opt-in stdin flags — never from CLI flags or implicit stdin.
package secrets

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
)

// MaxSecretFileBytes caps secret file and stdin reads to 16 KiB.
const MaxSecretFileBytes = 16 << 10

// Provider looks up named secrets from an external store (for example an OS
// keyring or enterprise secret manager).
type Provider interface {
	Get(ctx context.Context, name string) (value string, ok bool, err error)
}

// Resolver resolves named secrets in deterministic, fail-closed order:
// environment variable -> 0600 file in SecretsDir -> Providers -> explicit
// opt-in stdin (only when AllowStdinFor == name).
type Resolver struct {
	EnvPrefix     string
	SecretsDir    string
	Providers     []Provider
	Stdin         io.Reader
	AllowStdinFor string
	Redactor      *logx.Redactor
	LookupEnv     func(string) (string, bool)

	stdinOnce sync.Once
	stdinVal  string
	stdinErr  error
}

// Get resolves name according to Resolver precedence. When found, the value is
// registered in Redactor automatically so logs and errors never leak it.
func (r *Resolver) Get(ctx context.Context, name string) (string, bool, error) {
	cleaned := strings.TrimSpace(name)
	if cleaned == "" {
		return "", false, uai.UsageError("secret name must not be empty")
	}
	if val, ok := r.lookupEnv(cleaned); ok && val != "" {
		r.register(val)
		return val, true, nil
	}
	if r.SecretsDir != "" {
		val, ok, err := ReadSecretFile(r.SecretsDir, cleaned)
		if err != nil {
			return "", false, err
		}
		if ok {
			r.register(val)
			return val, true, nil
		}
	}
	for _, p := range r.Providers {
		if p == nil {
			continue
		}
		val, ok, err := p.Get(ctx, cleaned)
		if err != nil {
			return "", false, err
		}
		if ok && val != "" {
			r.register(val)
			return val, true, nil
		}
	}
	if r.AllowStdinFor != "" && strings.EqualFold(r.AllowStdinFor, cleaned) {
		if r.Stdin == nil {
			return "", false, uai.AuthError("stdin secret reader is not configured", "pipe secret to stdin or set "+cleaned)
		}
		r.stdinOnce.Do(func() {
			r.stdinVal, r.stdinErr = readBoundedSecret(r.Stdin)
		})
		if r.stdinErr != nil {
			return "", false, r.stdinErr
		}
		if r.stdinVal != "" {
			r.register(r.stdinVal)
			return r.stdinVal, true, nil
		}
	}
	return "", false, nil
}

// Require resolves name or returns a canonical auth_required *uai.Error.
func (r *Resolver) Require(ctx context.Context, name string) (string, error) {
	val, ok, err := r.Get(ctx, name)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", uai.AuthError(
			fmt.Sprintf("credential %s is not configured", name),
			fmt.Sprintf("Set %s in environment or store it in a 0600 secret file", name),
		)
	}
	return val, nil
}

func (r *Resolver) lookupEnv(name string) (string, bool) {
	lookup := r.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if r.EnvPrefix != "" {
		if val, ok := lookup(r.EnvPrefix + "_" + name); ok {
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				return trimmed, true
			}
		}
	}
	if val, ok := lookup(name); ok {
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			return trimmed, true
		}
	}
	return "", false
}

func (r *Resolver) register(val string) {
	if r.Redactor != nil {
		r.Redactor.Add(val)
	}
}

// ReadSecretFile opens relName inside dir via os.Root + O_NOFOLLOW, verifies
// the open descriptor is a regular file owned by the current user with 0600
// permissions (no group/world bits), and reads at most MaxSecretFileBytes.
func ReadSecretFile(dir, relName string) (string, bool, error) {
	if relName == "" || strings.Contains(relName, "/") || strings.Contains(relName, `\`) || filepath.Base(relName) != relName || relName == "." || relName == ".." {
		return "", false, uai.UsageError("invalid secret file name")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, uai.IOError("open secrets directory", err)
	}
	defer func() { _ = root.Close() }()

	f, err := openNoFollow(root, relName)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, uai.IOError("open secret file (symlinks are forbidden)", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", false, uai.IOError("stat secret file", err)
	}
	if !info.Mode().IsRegular() {
		return "", false, uai.AuthError("secret path must be a regular file", "replace non-regular secret file")
	}
	if err := checkSecretFileOwnershipAndPerm(info); err != nil {
		return "", false, err
	}
	val, err := readBoundedSecret(f)
	if err != nil {
		return "", false, err
	}
	if val == "" {
		return "", false, nil
	}
	return val, true, nil
}

func readBoundedSecret(r io.Reader) (string, error) {
	limited := &io.LimitedReader{R: r, N: MaxSecretFileBytes + 1}
	raw, err := io.ReadAll(limited)
	if err != nil {
		return "", uai.IOError("read secret", err)
	}
	if limited.N == 0 {
		return "", uai.UsageError("secret exceeds 16 KiB limit")
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}
