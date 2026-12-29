package surfaces

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/transport/httpapi"
	uaimcp "github.com/fmind/uai/transport/mcp"
	"github.com/fmind/uai/transport/proxy"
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
	mcpVerifier    auth.TokenVerifier
	httpVerifier   httpapi.AuthVerifier
	proxyVerifier  proxy.AuthVerifier
	authServers    []string
	requiredScopes []string
}

func resolveCLIAuth(c *ufcli.Command, mcpFallback auth.TokenVerifier, httpFallback httpapi.AuthVerifier, proxyFallback proxy.AuthVerifier, defaultServers, defaultScopes []string) (resolvedAuth, error) {
	res := resolvedAuth{
		mcpVerifier:    mcpFallback,
		httpVerifier:   httpFallback,
		proxyVerifier:  proxyFallback,
		authServers:    defaultServers,
		requiredScopes: defaultScopes,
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
	v, err := uaimcp.NewJWKSVerifier(uaimcp.JWKSConfig{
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
	if res.mcpVerifier == nil {
		res.mcpVerifier = v
	}
	if res.httpVerifier == nil {
		res.httpVerifier = bridgeTokenVerifierToHTTP(v, res.requiredScopes)
	}
	if res.proxyVerifier == nil {
		res.proxyVerifier = bridgeTokenVerifierToProxy(v, res.requiredScopes)
	}
	return res, nil
}

func bridgeTokenVerifierToHTTP(v auth.TokenVerifier, requiredScopes []string) httpapi.AuthVerifier {
	return func(ctx context.Context, r *http.Request) (httpapi.Principal, error) {
		rawTok, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			return httpapi.Principal{}, httpapi.ErrInvalidPrincipal
		}
		ti, err := v(ctx, rawTok, r)
		if err != nil || ti == nil {
			return httpapi.Principal{}, httpapi.ErrInvalidPrincipal
		}
		for _, reqScope := range requiredScopes {
			if !slices.Contains(ti.Scopes, reqScope) {
				return httpapi.Principal{}, httpapi.ErrInvalidPrincipal
			}
		}
		return httpapi.Principal{ID: ti.UserID, Scopes: ti.Scopes}, nil
	}
}

func bridgeTokenVerifierToProxy(v auth.TokenVerifier, requiredScopes []string) proxy.AuthVerifier {
	httpCheck := bridgeTokenVerifierToHTTP(v, requiredScopes)
	return func(ctx context.Context, r *http.Request) error {
		_, err := httpCheck(ctx, r)
		return err
	}
}

func extractBearerToken(header string) (string, bool) {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}
