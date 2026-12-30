package uai

import (
	"net/http"
	"slices"
	"strings"
)

// ContractVersion identifies the UAI wire and specification contract version.
const ContractVersion = "0.2"

// Canonical semantic CLI exit codes shared across every UAI binary.
const (
	ExitOK           = 0
	ExitRuntime      = 1
	ExitUsage        = 2
	ExitAuthRequired = 3
	ExitForbidden    = 4
	ExitNotFound     = 5
	ExitConflict     = 6
	ExitRateLimited  = 7
	ExitUpstream     = 8
	ExitTimeout      = 124
	ExitSIGINT       = 130
	ExitSIGTERM      = 143
)

// ErrorCode identifies a canonical snake_case UAI failure category projected
// consistently across CLI exit codes, stderr envelopes, MCP tool errors, and
// RFC 9457 HTTP Problem Details.
type ErrorCode string

// Canonical UAI error codes.
const (
	CodeUsage        ErrorCode = "usage_error"
	CodeAuthRequired ErrorCode = "auth_required"
	CodeForbidden    ErrorCode = "forbidden"
	CodeNotFound     ErrorCode = "not_found"
	CodeConflict     ErrorCode = "conflict"
	CodeRateLimited  ErrorCode = "rate_limited"
	CodeUpstream     ErrorCode = "upstream_error"
	CodeTimeout      ErrorCode = "timeout"
	CodeIO           ErrorCode = "io_error"
	CodeRuntime      ErrorCode = "runtime_error"
)

var allErrorCodes = []ErrorCode{
	CodeUsage,
	CodeAuthRequired,
	CodeForbidden,
	CodeNotFound,
	CodeConflict,
	CodeRateLimited,
	CodeUpstream,
	CodeTimeout,
	CodeIO,
	CodeRuntime,
}

var reservedRootCommands = []string{
	"api",
	"auth",
	"completion",
	"help",
	"manifest",
	"mcp",
	"prompt",
	"schema",
	"skill",
	"version",
}

// ErrorCodes returns a defensive copy of all canonical UAI error codes.
func ErrorCodes() []ErrorCode {
	return slices.Clone(allErrorCodes)
}

// Valid reports whether c is a recognized canonical UAI error code.
func (c ErrorCode) Valid() bool {
	return slices.Contains(allErrorCodes, c)
}

// ExitCode returns the semantic CLI exit code for c, failing closed to
// ExitRuntime for CodeIO, CodeRuntime, and unrecognized codes.
func (c ErrorCode) ExitCode() int {
	switch c {
	case CodeUsage:
		return ExitUsage
	case CodeAuthRequired:
		return ExitAuthRequired
	case CodeForbidden:
		return ExitForbidden
	case CodeNotFound:
		return ExitNotFound
	case CodeConflict:
		return ExitConflict
	case CodeRateLimited:
		return ExitRateLimited
	case CodeUpstream:
		return ExitUpstream
	case CodeTimeout:
		return ExitTimeout
	default:
		// CodeIO, CodeRuntime, and unknown codes fail closed to ExitRuntime.
		return ExitRuntime
	}
}

// HTTPStatus returns the canonical HTTP status code for c, failing closed to
// http.StatusInternalServerError for CodeIO, CodeRuntime, and unrecognized codes.
func (c ErrorCode) HTTPStatus() int {
	switch c {
	case CodeUsage:
		return http.StatusBadRequest
	case CodeAuthRequired:
		return http.StatusUnauthorized
	case CodeForbidden:
		return http.StatusForbidden
	case CodeNotFound:
		return http.StatusNotFound
	case CodeConflict:
		return http.StatusConflict
	case CodeRateLimited:
		return http.StatusTooManyRequests
	case CodeUpstream:
		return http.StatusBadGateway
	case CodeTimeout:
		return http.StatusGatewayTimeout
	default:
		// CodeIO, CodeRuntime, and unknown codes fail closed to 500.
		return http.StatusInternalServerError
	}
}

// Retryable reports whether callers may safely retry an idempotent request
// that failed with c after bounded backoff.
func (c ErrorCode) Retryable() bool {
	switch c {
	case CodeRateLimited, CodeUpstream, CodeTimeout:
		return true
	default:
		return false
	}
}

// ReservedRootCommands returns a sorted defensive copy of the top-level CLI
// command names reserved by UAI protocol surfaces.
func ReservedRootCommands() []string {
	return slices.Clone(reservedRootCommands)
}

// IsReservedRootCommand reports whether name collides with a UAI reserved
// top-level command (trimmed and matched case-insensitively).
func IsReservedRootCommand(name string) bool {
	cleaned := strings.ToLower(strings.TrimSpace(name))
	return slices.Contains(reservedRootCommands, cleaned)
}
