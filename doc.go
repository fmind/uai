// Package uai provides the core contract primitives for Universal Agent
// Interfaces (UAI): a lean Go framework for wrapping external APIs and tools
// once and projecting them across a Go SDK, agent-first CLI, MCP server, dual
// HTTP API, Agent Skill, Prompt library, and Agent Plugin.
//
// Core stays transport-agnostic and dependency-light so downstream SDK callers
// never inherit CLI, MCP, or HTTP server dependencies.
//
// # Core Entry Points
//
// Construct an application with [NewApp], then register typed operations with
// [MustHandleRead], [MustHandleWrite], [MustHandleLocalRead], or
// [MustHandleLocalWrite] using [OpSpec]. Surface runners (CLI, MCP, HTTP, auth,
// and manifest generation) live in the separate module
// github.com/fmind/uai/surfaces, and scaffolding/verification lives in
// github.com/fmind/uai/cmd/uai.
//
// Errors normalize to structured [Error] values with [ErrorCode] and exit-code
// constants ([ExitOK] and friends). Bounded responses and file downloads use
// [Page], [EnforceByteBudget], and [WriteFileConfined].
package uai
