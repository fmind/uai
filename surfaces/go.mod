module github.com/fmind/uai/surfaces

go 1.27

require (
	github.com/fmind/go-claims v0.7.0
	github.com/fmind/uai v0.2.0
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/google/jsonschema-go v0.4.4
	github.com/modelcontextprotocol/go-sdk v1.9.1
	github.com/urfave/cli/v3 v3.17.1
	golang.org/x/term v0.41.0
)

tool github.com/fmind/go-claims/cmd/go-claims

ignore (
	claims
)
