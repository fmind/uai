package surfaces

import (
	"slices"
	"strings"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpsec"
)

func serverAuthFlags() []ufcli.Flag {
	return []ufcli.Flag{
		&ufcli.StringFlag{Name: "jwks-url", Usage: "HTTPS JWKS URL for inbound OAuth 2.1 JWT verification"},
		&ufcli.StringFlag{Name: "jwt-issuer", Usage: "Expected JWT issuer (RFC 9207 iss) when --jwks-url is set"},
		&ufcli.StringFlag{Name: "jwt-audience", Usage: "Expected JWT audience (RFC 8707 aud) when --jwks-url is set"},
		&ufcli.StringSliceFlag{Name: "auth-server", Usage: "Authorization Server issuer URL(s) advertised in RFC 9728 metadata"},
		&ufcli.StringSliceFlag{Name: "required-scope", Usage: "OAuth 2.1 scope(s) required on all requests"},
		&ufcli.StringSliceFlag{Name: "allowed-origin", Usage: "Explicit trusted browser Origin(s) (e.g. http://localhost:6274 for MCP Inspector)"},
	}
}

type resolvedAuth struct {
	verifier       httpsec.AuthVerifier
	authServers    []string
	requiredScopes []string
}

func resolveCLIAuth(c *ufcli.Command, fallback httpsec.AuthVerifier, defaultServers, defaultScopes []string) (resolvedAuth, error) {
	res := resolvedAuth{
		verifier:       fallback,
		authServers:    slices.Clone(defaultServers),
		requiredScopes: slices.Clone(defaultScopes),
	}
	if servers := c.StringSlice("auth-server"); len(servers) > 0 {
		res.authServers = servers
	}
	if scopes := c.StringSlice("required-scope"); len(scopes) > 0 {
		res.requiredScopes = scopes
	}

	jwksURL := strings.TrimSpace(c.String("jwks-url"))
	if jwksURL == "" {
		return res, nil
	}
	issuer := strings.TrimSpace(c.String("jwt-issuer"))
	audience := strings.TrimSpace(c.String("jwt-audience"))
	if issuer == "" || audience == "" {
		return resolvedAuth{}, uai.UsageError("--jwks-url requires both --jwt-issuer and --jwt-audience")
	}
	v, err := httpsec.NewJWKSVerifier(httpsec.JWKSConfig{
		JWKSURL:  jwksURL,
		Issuer:   issuer,
		Audience: audience,
	})
	if err != nil {
		return resolvedAuth{}, err
	}
	if len(res.authServers) == 0 {
		res.authServers = []string{issuer}
	}
	res.verifier = v
	return res, nil
}
