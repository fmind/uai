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

// ProgressFunc receives bounded progress updates reported by long-running
// operation handlers (projected to MCP NotifyProgress or CLI stderr).
type ProgressFunc func(current, total float64, message string)

type (
	secretsCtxKey     struct{}
	loggerCtxKey      struct{}
	traceparentCtxKey struct{}
	progressCtxKey    struct{}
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

// WithTraceparent attaches a validated W3C traceparent header to ctx so
// outbound httpclient calls propagate distributed trace context cleanly.
func WithTraceparent(ctx context.Context, traceparent string) context.Context {
	if traceparent == "" {
		return ctx
	}
	return context.WithValue(ctx, traceparentCtxKey{}, traceparent)
}

// TraceparentFromContext returns the W3C traceparent stored in ctx, if any.
func TraceparentFromContext(ctx context.Context) string {
	tp, _ := ctx.Value(traceparentCtxKey{}).(string)
	return tp
}

// WithProgress attaches a ProgressFunc callback to ctx for long-running ops.
func WithProgress(ctx context.Context, fn ProgressFunc) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, progressCtxKey{}, fn)
}

// ReportProgress emits a progress update to any transport listener attached to
// ctx (such as MCP notifications/progress); it is a safe no-op otherwise.
func ReportProgress(ctx context.Context, current, total float64, message string) {
	if fn, ok := ctx.Value(progressCtxKey{}).(ProgressFunc); ok && fn != nil {
		fn(current, total, message)
	}
}
