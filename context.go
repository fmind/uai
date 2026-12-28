package uai

import (
	"context"
	"log/slog"
)

// SecretLookup resolves named secrets at runtime without creating import cycles
// between root uai, pure domain SDKs, and uai/secrets. *secrets.Resolver
// implements SecretLookup directly.
type SecretLookup interface {
	Get(ctx context.Context, name string) (string, bool, error)
	Require(ctx context.Context, name string) (string, error)
}

type (
	secretsCtxKey struct{}
	loggerCtxKey  struct{}
)

// WithSecrets attaches a SecretLookup to ctx so SDK handlers automatically
// honor runner --secret-stdin, XDG secret files, and redactor registration.
func WithSecrets(ctx context.Context, s SecretLookup) context.Context {
	if s == nil {
		return ctx
	}
	return context.WithValue(ctx, secretsCtxKey{}, s)
}

// SecretsFromContext returns the SecretLookup attached by runner or transport,
// or nil when none was injected.
func SecretsFromContext(ctx context.Context) SecretLookup {
	s, _ := ctx.Value(secretsCtxKey{}).(SecretLookup)
	return s
}

// WithLogger attaches a redacted *slog.Logger to ctx.
func WithLogger(ctx context.Context, l *slog.Logger) context.Context {
	if l == nil {
		return ctx
	}
	return context.WithValue(ctx, loggerCtxKey{}, l)
}

// LoggerFromContext returns the *slog.Logger attached by runner or transport,
// or nil when none was injected.
func LoggerFromContext(ctx context.Context) *slog.Logger {
	l, _ := ctx.Value(loggerCtxKey{}).(*slog.Logger)
	return l
}
