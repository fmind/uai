package surfaces

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpsec"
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

func serverFeatureFlags(defaults Features) []ufcli.Flag {
	win := defaults.RateLimitWindow
	if win <= 0 {
		win = time.Minute
	}
	depDefault := ""
	if !defaults.DeprecationAt.IsZero() {
		depDefault = defaults.DeprecationAt.UTC().Format(time.RFC3339)
	}
	sunsetDefault := ""
	if !defaults.SunsetAt.IsZero() {
		sunsetDefault = defaults.SunsetAt.UTC().Format(time.RFC3339)
	}
	return []ufcli.Flag{
		&ufcli.IntFlag{Name: "pre-auth-rate-limit", Value: defaults.PreAuthRateLimit, Usage: "Opt-in per-IP requests per window enforced before auth (0 disables)"},
		&ufcli.IntFlag{Name: "rate-limit", Value: defaults.RateLimit, Usage: "Opt-in per-principal/IP requests per window enforced after auth (0 disables)"},
		&ufcli.DurationFlag{Name: "rate-limit-window", Value: win, Usage: "Fixed window duration for rate limiters"},
		&ufcli.BoolFlag{Name: "idempotency", Value: defaults.Idempotency, Usage: "Opt-in bounded in-memory Idempotency-Key enforcement on state-creating POSTs"},
		&ufcli.StringSliceFlag{Name: "trusted-proxy", Usage: "Opt-in CIDR prefix(es) trusted for X-Forwarded-For client IP resolution"},
		&ufcli.DurationFlag{Name: "public-cache-max-age", Value: defaults.PublicCacheMaxAge, Usage: "Opt-in default public Cache-Control max-age for unauthenticated GET/HEAD responses (0 disables)"},
		&ufcli.StringFlag{Name: "deprecation-at", Value: depDefault, Usage: "Opt-in RFC 9745 Deprecation timestamp (RFC3339)"},
		&ufcli.StringFlag{Name: "sunset-at", Value: sunsetDefault, Usage: "Opt-in RFC 8594 Sunset timestamp (RFC3339)"},
		&ufcli.StringFlag{Name: "sunset-link", Value: defaults.SunsetLink, Usage: "Opt-in migration guide URL advertised in Link rel=sunset header"},
	}
}

func proxyFeatureFlags(defaults Features) []ufcli.Flag {
	win := defaults.RateLimitWindow
	if win <= 0 {
		win = time.Minute
	}
	depDefault := ""
	if !defaults.DeprecationAt.IsZero() {
		depDefault = defaults.DeprecationAt.UTC().Format(time.RFC3339)
	}
	sunsetDefault := ""
	if !defaults.SunsetAt.IsZero() {
		sunsetDefault = defaults.SunsetAt.UTC().Format(time.RFC3339)
	}
	return []ufcli.Flag{
		&ufcli.IntFlag{Name: "pre-auth-rate-limit", Value: defaults.PreAuthRateLimit, Usage: "Opt-in per-IP requests per window enforced before auth (0 disables)"},
		&ufcli.DurationFlag{Name: "rate-limit-window", Value: win, Usage: "Fixed window duration for pre-auth rate limiter"},
		&ufcli.StringSliceFlag{Name: "trusted-proxy", Usage: "Opt-in CIDR prefix(es) trusted for X-Forwarded-For client IP resolution"},
		&ufcli.StringFlag{Name: "deprecation-at", Value: depDefault, Usage: "Opt-in RFC 9745 Deprecation timestamp (RFC3339)"},
		&ufcli.StringFlag{Name: "sunset-at", Value: sunsetDefault, Usage: "Opt-in RFC 8594 Sunset timestamp (RFC3339)"},
		&ufcli.StringFlag{Name: "sunset-link", Value: defaults.SunsetLink, Usage: "Opt-in migration guide URL advertised in Link rel=sunset header"},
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
	// Explicit CLI --jwks-url always takes precedence over code-level fallbacks.
	res.verifier = v
	return res, nil
}

func resolveCLIFeatures(c *ufcli.Command, defaults Features) (Features, error) {
	f := defaults
	f.TrustedProxies = slices.Clone(defaults.TrustedProxies)
	if c.IsSet("pre-auth-rate-limit") {
		f.PreAuthRateLimit = c.Int("pre-auth-rate-limit")
	}
	if c.IsSet("rate-limit") {
		f.RateLimit = c.Int("rate-limit")
	}
	if c.IsSet("rate-limit-window") {
		f.RateLimitWindow = c.Duration("rate-limit-window")
	}
	if c.IsSet("idempotency") {
		f.Idempotency = c.Bool("idempotency")
	}
	if rawCIDRs := c.StringSlice("trusted-proxy"); len(rawCIDRs) > 0 {
		prefixes := make([]netip.Prefix, 0, len(rawCIDRs))
		for _, raw := range rawCIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return Features{}, uai.UsageError(fmt.Sprintf("invalid --trusted-proxy CIDR %q", raw))
			}
			prefixes = append(prefixes, p)
		}
		f.TrustedProxies = prefixes
	}
	if c.IsSet("public-cache-max-age") {
		f.PublicCacheMaxAge = c.Duration("public-cache-max-age")
	}
	if c.IsSet("deprecation-at") {
		ts, err := parseOptionalRFC3339(c.String("deprecation-at"), "--deprecation-at")
		if err != nil {
			return Features{}, err
		}
		f.DeprecationAt = ts
	}
	if c.IsSet("sunset-at") {
		ts, err := parseOptionalRFC3339(c.String("sunset-at"), "--sunset-at")
		if err != nil {
			return Features{}, err
		}
		f.SunsetAt = ts
	}
	if c.IsSet("sunset-link") {
		f.SunsetLink = strings.TrimSpace(c.String("sunset-link"))
	}
	if f.PreAuthRateLimit < 0 {
		return Features{}, uai.UsageError("--pre-auth-rate-limit must not be negative")
	}
	if f.RateLimit < 0 {
		return Features{}, uai.UsageError("--rate-limit must not be negative")
	}
	if f.PublicCacheMaxAge < 0 {
		return Features{}, uai.UsageError("--public-cache-max-age must not be negative")
	}
	if f.RateLimitWindow <= 0 {
		f.RateLimitWindow = time.Minute
	}
	return f, nil
}

func parseOptionalRFC3339(raw, flagName string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return time.Time{}, uai.UsageError(fmt.Sprintf("invalid %s timestamp (expected RFC3339)", flagName))
	}
	return t.UTC(), nil
}
