package surfaces_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fmind/go-claims"
	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/secrets"
)

var modCore = claims.Module{
	Slug:        "core",
	Title:       "Core Contract & Primitives",
	Description: "Canonical error taxonomy, reserved CLI namespaces, tri-schema compilation, response byte budgets, secrets, and SSRF-safe HTTP egress.",
}

func TestCoreErrorTaxonomy(t *testing.T) {
	t.Parallel()

	modCore.Test(t, claims.Spec{
		ID:          "CORE-ERR-TAXONOMY",
		Title:       "All 10 canonical error codes map deterministically to semantic CLI exit codes, HTTP statuses, and retryability",
		Description: "Every canonical UAI error code maps to one stable semantic exit code, RFC 9457 HTTP status, and retryable bit while unrecognized codes fail closed.",
		Tags:        []string{"core", "errors", "cli", "http"},
	}, func(c *claims.C) {
		type wantMapping struct {
			code      uai.ErrorCode
			exitCode  int
			httpCode  int
			retryable bool
		}
		cases := []wantMapping{
			{uai.CodeUsage, uai.ExitUsage, http.StatusBadRequest, false},
			{uai.CodeAuthRequired, uai.ExitAuthRequired, http.StatusUnauthorized, false},
			{uai.CodeForbidden, uai.ExitForbidden, http.StatusForbidden, false},
			{uai.CodeNotFound, uai.ExitNotFound, http.StatusNotFound, false},
			{uai.CodeConflict, uai.ExitConflict, http.StatusConflict, false},
			{uai.CodeRateLimited, uai.ExitRateLimited, http.StatusTooManyRequests, true},
			{uai.CodeUpstream, uai.ExitUpstream, http.StatusBadGateway, true},
			{uai.CodeTimeout, uai.ExitTimeout, http.StatusGatewayTimeout, true},
			{uai.CodeIO, uai.ExitRuntime, http.StatusInternalServerError, false},
			{uai.CodeRuntime, uai.ExitRuntime, http.StatusInternalServerError, false},
		}

		c.Step("Verify ErrorCodes() returns all 10 canonical codes defensively", func() {
			got := uai.ErrorCodes()
			if len(got) != len(cases) {
				c.Fatalf("len(ErrorCodes()) = %d, want %d", len(got), len(cases))
			}
			got[0] = "mutated"
			if uai.ErrorCodes()[0] != uai.CodeUsage {
				c.Fatal("ErrorCodes() returned a shared backing slice")
			}
			c.Record("error_code_count", len(cases))
		})

		c.Step("Verify exact semantic exit code, HTTP status, and retryability for each code", func() {
			for _, tc := range cases {
				if !tc.code.Valid() {
					c.Fatalf("%q.Valid() = false, want true", tc.code)
				}
				if got := tc.code.ExitCode(); got != tc.exitCode {
					c.Fatalf("%q.ExitCode() = %d, want %d", tc.code, got, tc.exitCode)
				}
				if got := tc.code.HTTPStatus(); got != tc.httpCode {
					c.Fatalf("%q.HTTPStatus() = %d, want %d", tc.code, got, tc.httpCode)
				}
				if got := tc.code.Retryable(); got != tc.retryable {
					c.Fatalf("%q.Retryable() = %v, want %v", tc.code, got, tc.retryable)
				}
			}
			c.Record("contract_version", uai.ContractVersion)
		})

		entFieldError.Verify(c,
			claims.Constrain(claims.Accept("captures structured pointer and safe message", func() {
				err := uai.UsageError("invalid input", uai.FieldError{Pointer: "/q", Message: "required"})
				if len(err.FieldErrors) != 1 || err.FieldErrors[0].Pointer != "/q" {
					c.Fatalf("unexpected field errors: %+v", err.FieldErrors)
				}
			}), "pointer", "message"),
		)
		entErrorEnvelope.Verify(c,
			claims.Constrain(claims.Reject("unknown error codes fail closed to runtime_error", func() {
				unknown := uai.ErrorCode("unknown_code")
				if unknown.Valid() || unknown.ExitCode() != uai.ExitRuntime || unknown.HTTPStatus() != http.StatusInternalServerError || unknown.Retryable() {
					c.Fatal("unknown code did not fail closed")
				}
				hidden := uai.NormalizePrivateLookup(uai.ForbiddenError("tenant B owns id-99"), true)
				if hidden.Code != uai.CodeNotFound || strings.Contains(hidden.Message, "tenant B") {
					c.Fatalf("expected non-enumerating not_found, got %+v", hidden)
				}
				if dl := uai.NormalizeError(context.DeadlineExceeded); dl.Code != uai.CodeTimeout {
					c.Fatalf("expected timeout code, got %+v", dl)
				}
			}), "error_code"),
		)
	})
}

func TestCoreReservedRootCommands(t *testing.T) {
	t.Parallel()

	modCore.Test(t, claims.Spec{
		ID:          "CORE-RESERVED-CMDS",
		Title:       "Reserved top-level protocol commands are immutable and matched case-insensitively",
		Description: "UAI reserves protocol namespaces at the CLI root so domain operations never shadow api, auth, completion, help, manifest, mcp, prompt, schema, skill, or version.",
		Tags:        []string{"core", "cli"},
	}, func(c *claims.C) {
		c.Step("Verify reserved root list is sorted and defensive", func() {
			got := uai.ReservedRootCommands()
			want := []string{"api", "auth", "completion", "help", "manifest", "mcp", "prompt", "schema", "skill", "version"}
			if !slices.Equal(got, want) {
				c.Fatalf("ReservedRootCommands() = %v, want %v", got, want)
			}
			got[0] = "mutated"
			if uai.ReservedRootCommands()[0] != "api" {
				c.Fatal("ReservedRootCommands() returned a shared backing slice")
			}
			c.Record("reserved_commands", want)
		})

		c.Step("Verify case-insensitive collision checks and non-reserved domain names", func() {
			for _, name := range []string{"mcp", " MCP ", "Api", "Auth", "Manifest", "Skill", "PROMPT", "schema", "completion", "help", "version"} {
				if !uai.IsReservedRootCommand(name) {
					c.Fatalf("IsReservedRootCommand(%q) = false, want true", name)
				}
			}
			for _, domain := range []string{"datasets", "siren", "tabular", "resources"} {
				if uai.IsReservedRootCommand(domain) {
					c.Fatalf("IsReservedRootCommand(%q) = true, want false", domain)
				}
			}
		})
	})
}

func TestCoreTriSchemaCompiler(t *testing.T) {
	t.Parallel()

	modCore.Test(t, claims.Spec{
		ID:          "CORE-TRI-SCHEMA",
		Title:       "Operations compile once into JSON Schema 2020-12 input, output, and error schemas via google/jsonschema-go",
		Description: "Single schema compiler stamps $schema 2020-12, enforces additionalProperties: false on inputs, applies UAI constraint customizers and format validators, and forbids raw input values in field_errors.",
		Tags:        []string{"core", "schema"},
	}, func(c *claims.C) {
		type searchIn struct {
			Query     string `json:"q" jsonschema:"Search query string" uai:"minlen=2;maxlen=64;example=dvf"`
			DatasetID string `json:"dataset_id,omitzero" jsonschema:"UUID identifier" uai:"format=uuid"`
			Format    string `json:"format,omitzero" jsonschema:"Output format filter" uai:"enum=csv|parquet|json;default=csv"`
			Limit     int    `json:"limit,omitzero" jsonschema:"Maximum items" uai:"min=1;max=100;default=20"`
		}
		type datasetOut struct {
			ID    string   `json:"id"`
			Title string   `json:"title"`
			Tags  []string `json:"tags" uai:"nonnull"`
		}

		c.Step("Compile input, output, and error schemas with 2020-12 metadata and constraints", func() {
			inSchema, inRes, err := uai.CompileInputSchema(reflect.TypeFor[searchIn](), func(s *jsonschema.Schema) {
				s.Title = "SearchInput"
			})
			if err != nil {
				c.Fatalf("CompileInputSchema() error = %v", err)
			}
			if inSchema.Schema != uai.JSONSchema202012 || inSchema.Title != "SearchInput" || inSchema.AdditionalProperties == nil {
				c.Fatalf("unexpected input schema metadata: %+v", inSchema)
			}
			if err := uai.ValidateValue(inSchema, inRes, map[string]any{"q": "dvf", "dataset_id": "550e8400-e29b-41d4-a716-446655440000", "format": "csv", "limit": 10}); err != nil {
				c.Fatalf("valid input rejected: %v", err)
			}
			// Unknown property must fail closed (additionalProperties: false).
			if err := uai.ValidateValue(inSchema, inRes, map[string]any{"q": "dvf", "extra": true}); err == nil {
				c.Fatal("expected additionalProperties: false to reject unknown property")
			}
			// Invalid format must fail via explicit UAI format validator without leaking raw value.
			badErr := uai.ValidateValue(inSchema, inRes, map[string]any{"q": "dvf", "dataset_id": "not-a-uuid-SECRETVAL"})
			if badErr == nil {
				c.Fatal("expected invalid uuid format to fail")
			}
			uerr, ok := errors.AsType[*uai.Error](badErr)
			if !ok || uerr.Code != uai.CodeUsage || len(uerr.FieldErrors) == 0 {
				c.Fatalf("expected usage_error with field_errors, got %v", badErr)
			}
			if strings.Contains(uerr.FieldErrors[0].Message, "SECRETVAL") {
				c.Fatalf("field_error leaked raw input value: %+v", uerr.FieldErrors)
			}
			// Validation failures across enum, minLength, type, and minimum MUST redact raw values in Envelope JSON AND emit true JSON Pointers.
			for _, tc := range []struct {
				input   map[string]any
				secret  string
				wantPtr string
			}{
				{map[string]any{"q": "dvf", "format": "RAW_LEAK_TOKEN"}, "RAW_LEAK_TOKEN", "/format"},
				{map[string]any{"q": "X"}, `"X"`, "/q"},
				{map[string]any{"q": 987654}, "987654", "/q"},
				{map[string]any{"q": "dvf", "limit": -777}, "-777", "/limit"},
			} {
				vErr := uai.ValidateValue(inSchema, inRes, tc.input)
				vUErr, ok := errors.AsType[*uai.Error](vErr)
				if !ok || len(vUErr.FieldErrors) == 0 {
					c.Fatalf("expected usage_error with field_errors for %v, got %v", tc.input, vErr)
				}
				envRaw, mErr := json.Marshal(vUErr.Envelope(nil))
				if mErr != nil {
					c.Fatal(mErr)
				}
				if strings.Contains(string(envRaw), tc.secret) {
					c.Fatalf("envelope leaked raw input %q: %s", tc.secret, envRaw)
				}
				if vUErr.FieldErrors[0].Pointer != tc.wantPtr {
					c.Fatalf("expected pointer %q for %v, got %q (msg=%q)", tc.wantPtr, tc.input, vUErr.FieldErrors[0].Pointer, vUErr.FieldErrors[0].Message)
				}
			}

			// Verify ApplyDefaults, int64 > 2^53 precision preservation, App.Use middleware, and raised max_bytes ceiling.
			type bigIn struct {
				Snowflake int64  `json:"snowflake"`
				Limit     int    `json:"limit,omitzero" uai:"min=1;max=100;default=25"`
				Format    string `json:"format,omitzero" uai:"default=csv"`
			}
			type bigOut struct {
				Snowflake int64  `json:"snowflake"`
				Limit     int    `json:"limit"`
				Format    string `json:"format"`
				Blob      string `json:"blob"`
			}
			mwRan := false
			app := uai.NewApp("precision-demo", "0.1.0", "precision")
			app.Use(func(next uai.OpInvoker) uai.OpInvoker {
				return func(ctx context.Context, op *uai.Operation, rawInput any, opts uai.InvokeOptions) (uai.InvokeResult, error) {
					mwRan = true
					return next(ctx, op, rawInput, opts)
				}
			})
			const exactSnowflake int64 = 9007199254740993 // 2^53 + 1
			if err := uai.HandleRead(app, uai.OpSpec[bigIn, bigOut]{
				ID:      "records.get",
				Summary: "Fetch exact 64-bit record",
			}, func(_ context.Context, in bigIn) (bigOut, error) {
				return bigOut{Snowflake: in.Snowflake, Limit: in.Limit, Format: in.Format, Blob: strings.Repeat("a", 70<<10)}, nil
			}); err != nil {
				c.Fatal(err)
			}
			op, _ := app.Operation("records.get")
			got, err := op.Invoke(c.Context(), map[string]any{"snowflake": exactSnowflake}, uai.InvokeOptions{MaxResponseBytes: 128 << 10})
			if err != nil {
				c.Fatalf("expected raised max_bytes=128KiB and defaults to succeed, got %v", err)
			}
			rawGot, mErr := got.MarshalJSONBytes()
			if mErr != nil {
				c.Fatal(mErr)
			}
			if !mwRan || !strings.Contains(string(rawGot), "9007199254740993") || !strings.Contains(string(rawGot), `"limit":25`) || !strings.Contains(string(rawGot), `"format":"csv"`) {
				c.Fatalf("expected middleware, exact int64, and defaults applied: mw=%v raw=%s", mwRan, rawGot[:min(200, len(rawGot))])
			}
			// Requesting above hard MaxResponseBytesCeiling fails closed.
			if _, err := op.Invoke(c.Context(), map[string]any{"snowflake": exactSnowflake}, uai.InvokeOptions{MaxResponseBytes: uai.MaxResponseBytesCeiling + 1}); err == nil {
				c.Fatal("expected max_bytes above hard ceiling to fail")
			}

			outSchema, _, err := uai.CompileOutputSchema(reflect.TypeFor[datasetOut](), true, []string{"id"})
			if err != nil {
				c.Fatalf("CompileOutputSchema() error = %v", err)
			}
			if outSchema.Properties["tags"].Type != "array" {
				c.Fatalf("expected nonnull array type, got %+v", outSchema.Properties["tags"])
			}
			errSchema, _, err := uai.ErrorSchema()
			if err != nil || errSchema.Schema != uai.JSONSchema202012 || len(errSchema.Properties["error_code"].Enum) != 10 {
				c.Fatalf("unexpected ErrorSchema: err=%v schema=%+v", err, errSchema)
			}
			c.Record("schema_draft", uai.JSONSchema202012)
		})

		c.Step("Reject excessive JSON nesting depth", func() {
			inSchema, inRes, err := uai.CompileInputSchema(reflect.TypeFor[searchIn]())
			if err != nil {
				c.Fatal(err)
			}
			deep := map[string]any{"q": "dvf"}
			cur := deep
			for range uai.MaxJSONDepth + 5 {
				next := map[string]any{}
				cur["nested"] = next
				cur = next
			}
			if err := uai.ValidateValue(inSchema, inRes, deep); err == nil {
				c.Fatal("expected depth-64 limit to reject deeply nested payload")
			}
		})
	})
}

func TestCoreAppValidateFailClosed(t *testing.T) {
	t.Parallel()

	modCore.Test(t, claims.Spec{
		ID:          "CORE-APP-VALIDATE",
		Title:       "App.Validate fails closed on missing annotations, reserved CLI collisions, and credential input fields",
		Description: "Registration rejects omitted or contradictory safety annotations, domain verbs shadowing reserved root commands, and secret-named fields in operation In structs.",
		Tags:        []string{"core", "security"},
	}, func(c *claims.C) {
		type plainIn struct {
			ID string `json:"id"`
		}
		type secretIn struct {
			APIKey string `json:"api_key"`
		}
		type plainOut struct {
			OK bool `json:"ok"`
		}

		c.Step("Refuse credential fields in In structs", func() {
			app := uai.NewApp("demo", "0.1.0", "demo")
			err := uai.Handle(app, uai.OpSpec[secretIn, plainOut]{
				ID:          "bad.secret",
				Summary:     "Attempt secret input",
				CLIPath:     []string{"items", "get"},
				Annotations: uai.ReadOnly(),
			}, func(_ context.Context, _ secretIn) (plainOut, error) {
				return plainOut{OK: true}, nil
			})
			if err == nil || app.Validate() == nil {
				c.Fatal("expected registration and App.Validate to reject secret input field")
			}
		})

		c.Step("Refuse reserved CLI root commands", func() {
			app := uai.NewApp("demo", "0.1.0", "demo")
			err := uai.Handle(app, uai.OpSpec[plainIn, plainOut]{
				ID:          "bad.cli",
				Summary:     "Shadow mcp root",
				CLIPath:     []string{"mcp", "list"},
				Annotations: uai.ReadOnly(),
			}, func(_ context.Context, _ plainIn) (plainOut, error) {
				return plainOut{OK: true}, nil
			})
			if err == nil || app.Validate() == nil {
				c.Fatal("expected reserved CLI root collision to fail")
			}
		})

		c.Step("Refuse omitted or contradictory safety annotations", func() {
			app := uai.NewApp("demo", "0.1.0", "demo")
			_ = uai.Handle(app, uai.OpSpec[plainIn, plainOut]{
				ID:      "missing.ann",
				Summary: "Missing annotations",
				CLIPath: []string{"items", "get"},
			}, func(_ context.Context, _ plainIn) (plainOut, error) {
				return plainOut{OK: true}, nil
			})
			if err := app.Validate(); err == nil {
				c.Fatal("expected omitted Annotations to fail App.Validate()")
			}

			app2 := uai.NewApp("demo", "0.1.0", "demo")
			_ = uai.Handle(app2, uai.OpSpec[plainIn, plainOut]{
				ID:      "contra.ann",
				Summary: "Contradictory annotations",
				CLIPath: []string{"items", "delete"},
				Annotations: uai.Annotations{
					Explicit:    true,
					ReadOnly:    true,
					Destructive: true,
				},
			}, func(_ context.Context, _ plainIn) (plainOut, error) {
				return plainOut{OK: true}, nil
			})
			if err := app2.Validate(); err == nil {
				c.Fatal("expected ReadOnly+Destructive to fail App.Validate()")
			}
		})

		c.Step("Accept valid operations with explicit annotations and separate DryRunHandler", func() {
			app := uai.NewApp("demo", "0.1.0", "demo")
			err := uai.Handle(app, uai.OpSpec[plainIn, plainOut]{
				ID:          "items.delete",
				Summary:     "Delete an item by ID",
				CLIPath:     []string{"items", "delete"},
				HTTPMethod:  http.MethodDelete,
				HTTPPath:    "/v1/items/{id}",
				Annotations: uai.Mutating().AsDestructive().AsIdempotent(),
				DryRun: func(_ context.Context, in plainIn) (uai.DryRunResult, error) {
					return uai.DryRunResult{
						DryRun:         true,
						PlannedActions: []uai.DryRunAction{{Action: "DELETE", Target: in.ID, Summary: "delete item"}},
					}, nil
				},
			}, func(_ context.Context, _ plainIn) (plainOut, error) {
				return plainOut{OK: true}, nil
			})
			if err != nil || app.Validate() != nil {
				c.Fatalf("expected valid app, got regErr=%v valErr=%v", err, app.Validate())
			}
			op, _ := app.Operation("items.delete")
			res, err := op.Invoke(c.Context(), map[string]any{"id": "item-1"}, uai.InvokeOptions{DryRun: true})
			if err != nil {
				c.Fatalf("DryRun invoke failed: %v", err)
			}
			m, ok := res.Value.(map[string]any)
			dryRunFlag, _ := m["dry_run"].(bool)
			if !ok || !dryRunFlag {
				c.Fatalf("unexpected dry-run result: %#v", res.Value)
			}
		})
	})
}

func TestCoreResponseBoundsAndFields(t *testing.T) {
	t.Parallel()

	modCore.Test(t, claims.Spec{
		ID:          "CORE-BYTES-AND-FIELDS",
		Title:       "Responses enforce item and byte ceilings, schema-safe field masks, Unicode hygiene, and safe download receipts",
		Description: "Page[T] truncates cleanly at item boundaries under MaxResponseBytes (64 KiB) with actionable warnings, fields projection keeps outputSchema valid, and binary downloads write via os.Root and emit JSON receipts.",
		Tags:        []string{"core", "tokens", "security"},
	}, func(c *claims.C) {
		type item struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		type listIn struct {
			Limit int `json:"limit,omitzero"`
		}

		c.Step("Truncate Page[T] cleanly at item boundaries under MaxResponseBytes and strip invisible Unicode", func() {
			app := uai.NewApp("demo", "0.1.0", "demo")
			if err := uai.Handle(app, uai.OpSpec[listIn, uai.Page[item]]{
				ID:               "items.list",
				Summary:          "List items with byte cap and field projection",
				CLIPath:          []string{"items", "list"},
				Annotations:      uai.ReadOnly(),
				SupportsFields:   true,
				KeepRequired:     []string{"id"},
				MaxResponseBytes: 350,
			}, func(_ context.Context, _ listIn) (uai.Page[item], error) {
				items := make([]item, 10)
				for i := range items {
					items[i] = item{
						ID:    "id-" + string(rune('a'+i)),
						Title: "safe" + string(rune(0xE0041)) + string(rune(0x202E)) + "title",
						Body:  strings.Repeat("x", 80),
					}
				}
				return uai.Page[item]{Items: items, Limit: 10}, nil
			}); err != nil {
				c.Fatal(err)
			}
			op, _ := app.Operation("items.list")

			// Byte budget truncation + Unicode stripping.
			res, err := op.Invoke(c.Context(), map[string]any{}, uai.InvokeOptions{})
			if err != nil {
				c.Fatalf("Invoke() error = %v", err)
			}
			raw, err := res.MarshalJSONBytes()
			if err != nil {
				c.Fatal(err)
			}
			if len(raw) > 350 {
				c.Fatalf("serialized response %d bytes > 350 byte budget", len(raw))
			}
			obj, ok := res.Value.(map[string]any)
			if !ok {
				c.Fatalf("expected map response, got %T", res.Value)
			}
			truncatedFlag, _ := obj["truncated"].(bool)
			if !truncatedFlag {
				c.Fatalf("expected truncated=true, got %v", obj["truncated"])
			}
			if uai.HasUnsafeUnicode(string(raw)) {
				c.Fatalf("unsafe Unicode leaked into output: %q", string(raw))
			}

			// Schema-safe --fields projection validates cleanly against OutputSchema!
			proj, err := op.Invoke(c.Context(), map[string]any{}, uai.InvokeOptions{Fields: []string{"title"}, MaxResponseBytes: 4096})
			if err != nil {
				c.Fatalf("Invoke(fields) error = %v", err)
			}
			if err := op.ValidateOutput(proj.Value); err != nil {
				c.Fatalf("projected response failed OutputSchema validation: %v", err)
			}
			projMap, ok := proj.Value.(map[string]any)
			if !ok {
				c.Fatalf("expected projected map, got %T", proj.Value)
			}
			projItems, ok := projMap["items"].([]any)
			if !ok || len(projItems) == 0 {
				c.Fatalf("expected projected items slice, got %#v", projMap["items"])
			}
			first, ok := projItems[0].(map[string]any)
			if !ok {
				c.Fatalf("expected projected item map, got %T", projItems[0])
			}
			if _, hasBody := first["body"]; hasBody {
				c.Fatal("projected item must not contain unrequested body field")
			}
			if first["id"] == nil || first["title"] != "safetitle" {
				c.Fatalf("unexpected projected item: %#v", first)
			}
		})

		c.Step("Write binary download safely via os.Root and emit JSON receipt", func() {
			dir := c.TempDir()
			receipt, err := uai.WriteFileConfined(dir, "exports/data.csv", "text/csv", strings.NewReader("a,b\n1,2\n"), 1024, false)
			if err != nil {
				c.Fatalf("WriteFileConfined() error = %v", err)
			}
			if receipt.Bytes != 8 || !strings.HasPrefix(receipt.SHA256, "sha256:") {
				c.Fatalf("unexpected receipt: %+v", receipt)
			}
			// Traversal and overwrite without force must fail closed.
			if _, err := uai.WriteFileConfined(dir, "../escape.csv", "text/csv", strings.NewReader("x"), 1024, false); err == nil {
				c.Fatal("expected traversal to fail")
			}
			if _, err := uai.WriteFileConfined(dir, "exports/data.csv", "text/csv", strings.NewReader("x"), 1024, false); err == nil {
				c.Fatal("expected overwrite without force to fail")
			}
			c.Record("download_bytes", receipt.Bytes)
		})

		entPage.Verify(c,
			claims.Constrain(claims.Accept("trims items at byte budget and clears next_cursor on truncation", func() {
				p, err := uai.EnforceByteBudget(uai.Page[string]{
					Items:      []string{strings.Repeat("a", 80), strings.Repeat("b", 80)},
					Limit:      2,
					NextCursor: "cur-2",
				}, 140)
				if err != nil || !p.Truncated || p.NextCursor != "" || len(p.Items) >= 2 {
					c.Fatalf("expected truncated page with cleared cursor, got %+v err=%v", p, err)
				}
			}), "items", "truncated", "next_cursor"),
		)
	})
}

func TestCoreSecretsLogxAndHTTPClient(t *testing.T) {
	t.Parallel()

	modCore.Test(t, claims.Spec{
		ID:          "CORE-SECRETS-AND-HTTP",
		Title:       "Secrets, logx redaction, and httpclient enforce TOCTOU-safe files, SSRF IP pinning, and capped retries",
		Description: "Secret loading enforces O_NOFOLLOW + 0600 FD checks without implicit stdin fallback, logx recursively redacts groups/URLs/secret values, and httpclient enforces Proxy: nil, TLS 1.2+, RFC 6890/CGNAT/NAT64/metadata blocks, and bounded decompression.",
		Tags:        []string{"core", "security"},
	}, func(c *claims.C) {
		c.Step("Enforce 0600 + O_NOFOLLOW secret files and explicit-only stdin", func() {
			dir := c.TempDir()
			good := filepath.Join(dir, "GOOD_KEY")
			if err := os.WriteFile(good, []byte("super-secret-value-123\n"), 0o600); err != nil {
				c.Fatal(err)
			}
			wide := filepath.Join(dir, "WIDE_KEY")
			if err := os.WriteFile(wide, []byte("too-open\n"), 0o644); err != nil {
				c.Fatal(err)
			}
			link := filepath.Join(dir, "LINK_KEY")
			if err := os.Symlink(good, link); err != nil {
				c.Fatal(err)
			}

			redactor := logx.NewRedactor()
			res := &secrets.Resolver{
				SecretsDir: dir,
				Stdin:      strings.NewReader("stdin-payload-not-a-secret\n"),
				Redactor:   redactor,
				LookupEnv:  func(string) (string, bool) { return "", false },
			}
			bndLocalFS.Verify(c,
				claims.Accept("reads 0600 regular secret files without implicit stdin fallback", func() {
					v, found, gerr := res.Get(c.Context(), "GOOD_KEY")
					if gerr != nil || !found || v != "super-secret-value-123" {
						c.Fatalf("expected GOOD_KEY, got %q %v %v", v, found, gerr)
					}
					if _, ok, merr := res.Get(c.Context(), "MISSING_KEY"); merr != nil || ok {
						c.Fatalf("expected missing key without opt-in stdin, got ok=%v err=%v", ok, merr)
					}
				}),
				claims.Reject("rejects wide-mode and symlinked secret files via O_NOFOLLOW", func() {
					if runtime.GOOS != "windows" {
						if _, _, werr := res.Get(c.Context(), "WIDE_KEY"); werr == nil {
							c.Fatal("expected 0644 secret file to be rejected")
						}
					}
					if _, _, lerr := res.Get(c.Context(), "LINK_KEY"); lerr == nil {
						c.Fatal("expected symlink secret file to fail closed")
					}
				}),
			)

			// Verify recursive logx redaction on nested groups, *url.Error, and registered secret values.
			var logBuf bytes.Buffer
			logger := logx.NewLogger(&logBuf, logx.Options{Level: slog.LevelInfo, JSON: true, Redactor: redactor})
			badURL := (&url.URL{Scheme: "https", User: url.UserPassword("user", "pass"), Host: "api.example.com", Path: "/v1", RawQuery: "api_key=abc"}).String()
			logger.Info("calling upstream",
				slog.Group("req",
					slog.String("authorization", "Bearer raw-hdr"),
					slog.String("note", "leaked super-secret-value-123 here"),
					slog.Any("err", &url.Error{Op: "Get", URL: badURL, Err: errors.New("boom")}),
				),
			)
			logged := logBuf.String()
			for _, forbidden := range []string{"raw-hdr", "super-secret-value-123", "user:pass", "api_key=abc"} {
				if strings.Contains(logged, forbidden) {
					c.Fatalf("logx failed to redact %q in: %s", forbidden, logged)
				}
			}
		})

		c.Step("Enforce SSRF IP blocklist, bounded gzip decompression, and Retry-After cap in httpclient", func() {
			// Spin up local httptest server for gzip bomb + long Retry-After fast-fail tests.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/bomb":
					w.Header().Set("Content-Encoding", "gzip")
					gz := gzip.NewWriter(w)
					_, _ = gz.Write(bytes.Repeat([]byte("A"), 2048))
					_ = gz.Close()
				case "/slow-retry":
					w.Header().Set("Retry-After", "86400")
					w.WriteHeader(http.StatusTooManyRequests)
				default:
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"ok":true}`))
				}
			}))
			defer srv.Close()

			u, _ := url.Parse(srv.URL)
			hc, err := httpclient.New(httpclient.Config{
				AllowedHosts:      []string{u.Hostname()},
				AllowLoopback:     true,
				AllowInsecureHTTP: true,
				MaxResponseBytes:  256,
				MaxRetrySleep:     50 * time.Millisecond,
			})
			if err != nil {
				c.Fatal(err)
			}
			bndUpstream.Verify(c,
				claims.Accept("fetches bounded JSON from pinned upstream host", func() {
					if err := httpclient.ValidateIP(netip.MustParseAddr("1.1.1.1"), false); err != nil {
						c.Fatalf("expected public IP 1.1.1.1 allowed, got %v", err)
					}
					var res map[string]any
					if _, gerr := hc.GetJSON(c.Context(), srv.URL+"/ok", nil, &res); gerr != nil {
						c.Fatalf("expected /ok JSON success, got err=%v", gerr)
					}
					if okFlag, _ := res["ok"].(bool); !okFlag {
						c.Fatalf("expected ok=true, got out=%v", res)
					}
				}),
				claims.Reject("blocks private SSRF IPs, gzip decompression bombs, and long Retry-After waits", func() {
					blockedIPs := []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "64:ff9b::1.2.3.4", "fd00:ec2::254", "::ffff:127.0.0.1"}
					for _, raw := range blockedIPs {
						if err := httpclient.ValidateIP(netip.MustParseAddr(raw), false); err == nil {
							c.Fatalf("expected SSRF block for IP %s", raw)
						}
					}
					var res map[string]any
					if _, berr := hc.GetJSON(c.Context(), srv.URL+"/bomb", nil, &res); berr == nil {
						c.Fatal("expected gzip decompression bomb to fail closed")
					}
					_, rlErr := hc.GetJSON(c.Context(), srv.URL+"/slow-retry", nil, &res)
					uerr, ok := errors.AsType[*uai.Error](rlErr)
					if !ok || uerr.Code != uai.CodeRateLimited || uerr.RetryAfterMS < 86000000 {
						c.Fatalf("expected fast-fail rate_limited with retry_after_ms, got %v", rlErr)
					}
				}),
			)
		})
	})
}
