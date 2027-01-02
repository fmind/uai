package httpclient

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/fmind/uai"
)

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	prefix6to4       = netip.MustParsePrefix("2002::/16")
	prefixTeredo     = netip.MustParsePrefix("2001::/32")
	prefixDocV4A     = netip.MustParsePrefix("192.0.2.0/24")
	prefixDocV4B     = netip.MustParsePrefix("198.51.100.0/24")
	prefixDocV4C     = netip.MustParsePrefix("203.0.113.0/24")
	prefixBenchV4    = netip.MustParsePrefix("198.18.0.0/15")
	prefixThisNet    = netip.MustParsePrefix("0.0.0.0/8")
	prefixReservedV4 = netip.MustParsePrefix("240.0.0.0/4")
	prefixIETFProto  = netip.MustParsePrefix("192.0.0.0/24")
	prefix6to4Relay  = netip.MustParsePrefix("192.88.99.0/24")
	prefixDocV6      = netip.MustParsePrefix("2001:db8::/32")
	prefixDiscardV6  = netip.MustParsePrefix("100::/64")
	prefixCompatV6   = netip.MustParsePrefix("::/96")
	prefixTransV6    = netip.MustParsePrefix("::ffff:0:0:0/96")
	prefixSiteLocal  = netip.MustParsePrefix("fec0::/10")
	prefixBenchV6    = netip.MustParsePrefix("2001:2::/48")
	prefixOrchidV6   = netip.MustParsePrefix("2001:10::/28")
	prefixOrchid2V6  = netip.MustParsePrefix("2001:20::/28")
	addrAWSMetadata  = netip.MustParseAddr("fd00:ec2::254")
)

// ValidateIP rejects any private, loopback (unless allowLoopback), link-local,
// CGNAT, NAT64, metadata, 6to4, Teredo, multicast, unspecified, or zoned IP.
func ValidateIP(addr netip.Addr, allowLoopback bool) error {
	if !addr.IsValid() {
		return uai.UsageError("invalid IP address")
	}
	if addr.Zone() != "" {
		return uai.UsageError("zoned IP addresses are forbidden")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return uai.UsageError("loopback IP addresses are forbidden")
	}
	if addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() ||
		addr == addrAWSMetadata ||
		prefixCGNAT.Contains(addr) ||
		prefixNAT64Well.Contains(addr) ||
		prefixNAT64Local.Contains(addr) ||
		prefix6to4.Contains(addr) ||
		prefixTeredo.Contains(addr) ||
		prefixDocV4A.Contains(addr) ||
		prefixDocV4B.Contains(addr) ||
		prefixDocV4C.Contains(addr) ||
		prefixBenchV4.Contains(addr) ||
		prefixThisNet.Contains(addr) ||
		prefixReservedV4.Contains(addr) ||
		prefixIETFProto.Contains(addr) ||
		prefix6to4Relay.Contains(addr) ||
		prefixDocV6.Contains(addr) ||
		prefixDiscardV6.Contains(addr) ||
		prefixCompatV6.Contains(addr) ||
		prefixTransV6.Contains(addr) ||
		prefixSiteLocal.Contains(addr) ||
		prefixBenchV6.Contains(addr) ||
		prefixOrchidV6.Contains(addr) ||
		prefixOrchid2V6.Contains(addr) {
		return uai.UsageError("target IP address is in a blocked range")
	}
	return nil
}

// ValidateURL enforces scheme, port, userinfo, host allowlist, and path prefix.
func (c *Client) ValidateURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, uai.UsageError("invalid upstream URL")
	}
	if u.User != nil {
		return nil, uai.UsageError("userinfo in upstream URL is forbidden")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		if p := u.Port(); p != "" && !c.cfg.AllowInsecureHTTP {
			if _, ok := c.httpsPorts[p]; !ok {
				return nil, uai.UsageError("non-allowlisted HTTPS port is forbidden")
			}
		}
	case "http":
		if !c.cfg.AllowInsecureHTTP {
			return nil, uai.UsageError("plain HTTP is forbidden; HTTPS is required")
		}
	default:
		return nil, uai.UsageError("unsupported URL scheme")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !c.isHostAllowed(host) {
		return nil, uai.UsageError("upstream host is not in allowlist")
	}
	if len(c.cfg.AllowedPathPrefixes) > 0 {
		if err := validateURLPathAllowed(u, c.cfg.AllowedPathPrefixes); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func validateURLPathAllowed(u *url.URL, prefixes []string) error {
	rawEscaped := strings.ToLower(u.EscapedPath())
	for _, bad := range []string{"..", "%2e", "%2f", "%5c", "%25", `\`, ";", "%3b", "%00", "%7f"} {
		if strings.Contains(rawEscaped, bad) {
			return uai.UsageError("upstream URL path contains disallowed traversal or encoding")
		}
	}
	if hasEncodedControlByte(rawEscaped) {
		return uai.UsageError("upstream URL path contains percent-encoded control bytes")
	}
	for _, r := range u.Path {
		if r < 0x20 || r == 0x7F || r == '\\' || r == ';' {
			return uai.UsageError("upstream URL path contains disallowed control or delimiter character")
		}
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
	for _, prefix := range prefixes {
		p := path.Clean("/" + strings.TrimPrefix(prefix, "/"))
		if p == "/" || cleaned == p || strings.HasPrefix(cleaned, p+"/") {
			return nil
		}
	}
	return uai.UsageError("upstream path is outside allowed prefixes")
}

func hasEncodedControlByte(lower string) bool {
	for i := 0; i+2 < len(lower); i++ {
		if lower[i] != '%' {
			continue
		}
		if (lower[i+1] == '0' || lower[i+1] == '1') && isHexDigit(lower[i+2]) {
			return true
		}
	}
	return false
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func (c *Client) pinnedDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, uai.UsageError("invalid target host:port")
	}
	if !c.isHostAllowed(strings.ToLower(host)) {
		return nil, uai.UsageError("dial host is not in allowlist")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, uai.UpstreamError("resolve upstream host", err)
	}
	var valid []netip.Addr
	for _, ip := range ips {
		if err := ValidateIP(ip, c.cfg.AllowLoopback); err != nil {
			return nil, err
		}
		valid = append(valid, ip.Unmap())
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range valid {
		conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, uai.UpstreamError("connect to upstream host", lastErr)
}

var safeCrossOriginRedirectHeaders = []string{
	"Accept",
	"Accept-Encoding",
	"Accept-Language",
	"User-Agent",
	"Traceparent",
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > c.maxRedirects {
		return uai.UpstreamError("too many upstream redirects", nil)
	}
	initial := via[0]
	prev := via[len(via)-1]
	if (strings.EqualFold(initial.URL.Scheme, "https") || strings.EqualFold(prev.URL.Scheme, "https")) && !strings.EqualFold(req.URL.Scheme, "https") {
		return uai.UpstreamError("HTTPS downgrade redirect rejected", nil)
	}
	if _, err := c.ValidateURL(req.URL.String()); err != nil {
		return err
	}
	// Strip sensitive headers whenever the redirect leaves the initial origin
	// OR any prior hop left it, preventing Go's makeHeadersCopier from
	// re-injecting via[0] credentials on multi-hop redirects (A -> B/1 -> B/2
	// or A -> B -> A).
	originChanged := !sameOrigin(initial.URL, req.URL)
	if !originChanged {
		for _, hop := range via[1:] {
			if !sameOrigin(initial.URL, hop.URL) {
				originChanged = true
				break
			}
		}
	}
	if originChanged {
		clean := make(http.Header)
		for _, hdr := range safeCrossOriginRedirectHeaders {
			if vals := req.Header.Values(hdr); len(vals) > 0 {
				clean[http.CanonicalHeaderKey(hdr)] = slices.Clone(vals)
			}
		}
		req.Header = clean //nolint:gosec // G119: replaces req.Header with explicit non-sensitive allowlist on cross-origin redirect
		return nil
	}
	if c.httpClient.Jar != nil {
		dedupeRequestCookiesAgainstJar(req, c.httpClient.Jar)
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	schemeA := strings.ToLower(a.Scheme)
	schemeB := strings.ToLower(b.Scheme)
	if schemeA != schemeB {
		return false
	}
	return canonicalOriginHost(a, schemeA) == canonicalOriginHost(b, schemeB)
}

func canonicalOriginHost(u *url.URL, scheme string) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func dedupeRequestCookiesAgainstJar(req *http.Request, jar http.CookieJar) {
	if req == nil || req.URL == nil || jar == nil || req.Header.Get("Cookie") == "" {
		return
	}
	jarCookies := jar.Cookies(req.URL)
	if len(jarCookies) == 0 {
		return
	}
	inJar := make(map[string]struct{}, len(jarCookies))
	for _, ck := range jarCookies {
		inJar[ck.Name] = struct{}{}
	}
	reqCookies := req.Cookies()
	req.Header.Del("Cookie")
	var kept []string
	for _, ck := range reqCookies {
		if _, rotated := inJar[ck.Name]; rotated {
			continue
		}
		kept = append(kept, ck.Name+"="+ck.Value)
	}
	if len(kept) > 0 {
		req.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

type confinedPSL struct {
	hosts    map[string]struct{}
	suffixes []string
}

func (confinedPSL) String() string { return "uai-confined-psl" }

// PublicSuffix fails closed: only domains explicitly listed in AllowedHosts
// (not bare TLDs or AllowedHostSuffixes boundaries) may carry domain-scoped
// cookies across subdomains. All other domains behave as public suffixes,
// keeping cookies strictly host-only and preventing cross-host cookie tossing.
func (p confinedPSL) PublicSuffix(domain string) string {
	clean := strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if clean == "" || !strings.Contains(clean, ".") {
		return clean
	}
	if slices.Contains(p.suffixes, clean) {
		return clean
	}
	if _, explicitlyAllowed := p.hosts[clean]; explicitlyAllowed {
		if _, parent, ok := strings.Cut(clean, "."); ok && parent != "" {
			return parent
		}
	}
	return clean
}

type confinedCookieJar struct {
	client *Client
	inner  http.CookieJar
}

func (j *confinedCookieJar) Cookies(u *url.URL) []*http.Cookie {
	if u == nil || !j.client.isHostAllowed(strings.ToLower(u.Hostname())) {
		return nil
	}
	return j.inner.Cookies(u)
}

func (j *confinedCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u == nil || len(cookies) == 0 {
		return
	}
	reqHost := strings.ToLower(u.Hostname())
	if !j.client.isHostAllowed(reqHost) {
		return
	}
	filtered := make([]*http.Cookie, 0, len(cookies))
	for _, ck := range cookies {
		if ck == nil {
			continue
		}
		cp := *ck //nolint:gosec // G124: copies server-sent Set-Cookie attributes intact during allowlist confinement
		if cp.Domain != "" {
			dom := strings.ToLower(strings.Trim(strings.TrimSpace(cp.Domain), "."))
			if dom == "" || !strings.Contains(dom, ".") {
				continue
			}
			if dom == reqHost {
				// Scope explicitly matching the origin host as host-only.
				cp.Domain = ""
			} else {
				if !strings.HasSuffix(reqHost, "."+dom) {
					continue
				}
				if slices.Contains(j.client.suffixes, dom) {
					continue
				}
				if _, explicitlyAllowed := j.client.hosts[dom]; !explicitlyAllowed {
					continue
				}
			}
		}
		filtered = append(filtered, &cp)
	}
	if len(filtered) > 0 {
		j.inner.SetCookies(u, filtered)
	}
}

func (c *Client) isHostAllowed(host string) bool {
	if c.cfg.AllowPublicHTTPS {
		return true
	}
	if _, ok := c.hosts[host]; ok {
		return true
	}
	for _, sfx := range c.suffixes {
		if host == sfx || strings.HasSuffix(host, "."+sfx) {
			return true
		}
	}
	return false
}

var sensitiveReqHeaderTokens = []string{
	"authorization",
	"cookie",
	"token",
	"secret",
	"key",
	"credential",
}

func hasSensitiveRequestHeader(hdr http.Header) bool {
	for name := range hdr {
		lower := strings.ToLower(strings.TrimSpace(name))
		for _, tok := range sensitiveReqHeaderTokens {
			if strings.Contains(lower, tok) {
				return true
			}
		}
	}
	return false
}
