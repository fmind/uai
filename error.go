package uai

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// FieldError describes a schema or validation error at a JSON Pointer path
// without ever reflecting raw untrusted input values.
type FieldError struct {
	Pointer string `json:"pointer"`
	Message string `json:"message"`
}

// ErrorEnvelope is the canonical redacted wire representation of a UAI error
// emitted on CLI stderr, MCP isError tool results, and HTTP Problem Details.
type ErrorEnvelope struct {
	ErrorCode    ErrorCode    `json:"error_code"`
	Message      string       `json:"message"`
	Retryable    bool         `json:"retryable"`
	Hint         string       `json:"hint,omitzero"`
	RetryAfterMS int64        `json:"retry_after_ms,omitzero"`
	FieldErrors  []FieldError `json:"field_errors,omitempty"`
}

// Error represents a structured UAI operation error with an internal Cause
// that is logged via log/slog and never serialized to external callers.
type Error struct {
	Code         ErrorCode
	Message      string
	Hint         string
	RetryAfterMS int64
	FieldErrors  []FieldError
	Cause        error
	HTTPStatus   int
	OutputBudget bool
}

// NewError constructs a canonical Error for code and safe message.
func NewError(code ErrorCode, message string) *Error {
	if !code.Valid() {
		code = CodeRuntime
	}
	return &Error{Code: code, Message: message}
}

// UsageError creates a usage_error (CLI exit 2, HTTP 400/422).
func UsageError(message string, fields ...FieldError) *Error {
	return &Error{Code: CodeUsage, Message: message, FieldErrors: fields}
}

// AuthError creates an auth_required error (CLI exit 3, HTTP 401).
func AuthError(message, hint string) *Error {
	return &Error{Code: CodeAuthRequired, Message: message, Hint: hint}
}

// ForbiddenError creates a forbidden error (CLI exit 4, HTTP 403).
func ForbiddenError(message string) *Error {
	return &Error{Code: CodeForbidden, Message: message}
}

// NotFoundError creates a not_found error (CLI exit 5, HTTP 404).
func NotFoundError(message string) *Error {
	return &Error{Code: CodeNotFound, Message: message}
}

// ConflictError creates a conflict error (CLI exit 6, HTTP 409).
func ConflictError(message string) *Error {
	return &Error{Code: CodeConflict, Message: message}
}

// RateLimitedError creates a rate_limited error (CLI exit 7, HTTP 429).
func RateLimitedError(message string, retryAfter time.Duration) *Error {
	var ms int64
	if retryAfter > 0 {
		ms = retryAfter.Milliseconds()
	}
	return &Error{Code: CodeRateLimited, Message: message, RetryAfterMS: ms}
}

// UpstreamError creates an upstream_error (CLI exit 8, HTTP 502).
func UpstreamError(message string, cause error) *Error {
	return &Error{Code: CodeUpstream, Message: message, Cause: cause}
}

// TimeoutError creates a timeout error (CLI exit 124, HTTP 504).
func TimeoutError(message string, cause error) *Error {
	return &Error{Code: CodeTimeout, Message: message, Cause: cause}
}

// IOError creates an io_error (CLI exit 1, HTTP 500).
func IOError(message string, cause error) *Error {
	return &Error{Code: CodeIO, Message: message, Cause: cause}
}

// RuntimeError creates a runtime_error (CLI exit 1, HTTP 500).
func RuntimeError(message string, cause error) *Error {
	return &Error{Code: CodeRuntime, Message: message, Cause: cause}
}

// Error implements the error interface with a safe single-line summary.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message == "" {
		return string(e.Code)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap returns the internal Cause so errors.Is and errors.As work cleanly.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// WithHint returns a shallow copy carrying hint.
func (e *Error) WithHint(hint string) *Error {
	cp := *e
	cp.Hint = hint
	return &cp
}

// WithCause returns a shallow copy carrying cause.
func (e *Error) WithCause(cause error) *Error {
	cp := *e
	cp.Cause = cause
	return &cp
}

// WithRetryAfter returns a shallow copy with RetryAfterMS set from d.
func (e *Error) WithRetryAfter(d time.Duration) *Error {
	cp := *e
	if d > 0 {
		cp.RetryAfterMS = d.Milliseconds()
	}
	return &cp
}

// WithHTTPStatus returns a shallow copy overriding the HTTP Problem Details
// status code (for example 413 or 415) without abusing Hint.
func (e *Error) WithHTTPStatus(status int) *Error {
	cp := *e
	cp.HTTPStatus = status
	return &cp
}

// Envelope converts e into a wire-safe ErrorEnvelope, passing every string
// field through redactFn (if non-nil) and stripping unsafe Unicode.
func (e *Error) Envelope(redactFn func(string) string) ErrorEnvelope {
	scrub := func(s string) string {
		cleaned := SanitizeUntrustedText(s)
		if redactFn != nil {
			cleaned = redactFn(cleaned)
		}
		return cleaned
	}
	code := e.Code
	if !code.Valid() {
		code = CodeRuntime
	}
	env := ErrorEnvelope{
		ErrorCode:    code,
		Message:      scrub(e.Message),
		Retryable:    code.Retryable(),
		Hint:         scrub(e.Hint),
		RetryAfterMS: e.RetryAfterMS,
	}
	if len(e.FieldErrors) > 0 {
		env.FieldErrors = make([]FieldError, len(e.FieldErrors))
		for i, fe := range e.FieldErrors {
			env.FieldErrors[i] = FieldError{
				Pointer: scrub(fe.Pointer),
				Message: scrub(fe.Message),
			}
		}
	}
	return env
}

// NormalizeError converts any Go error into a redacted *Error without leaking
// internal cause messages onto external surfaces.
func NormalizeError(err error) *Error {
	if err == nil {
		return nil
	}
	if uerr, ok := errors.AsType[*Error](err); ok {
		return uerr
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return TimeoutError("operation timed out", err)
	}
	return RuntimeError("internal execution failure", err)
}

// NormalizePrivateLookup converts CodeForbidden into CodeNotFound with a
// non-enumerating message when tenantPrivate is true.
func NormalizePrivateLookup(err error, tenantPrivate bool) *Error {
	uerr := NormalizeError(err)
	if uerr == nil || !tenantPrivate {
		return uerr
	}
	if uerr.Code == CodeForbidden {
		return &Error{
			Code:    CodeNotFound,
			Message: "requested resource was not found",
			Cause:   uerr.Cause,
		}
	}
	return uerr
}
