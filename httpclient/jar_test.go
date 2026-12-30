package httpclient

import (
	"net/http"
	"net/url"
	"testing"
)

func TestConfinedCookieJarAndSameOriginNormalization(t *testing.T) {
	t.Parallel()

	// Confined CookieJar rejects domain cookies on single-label TLDs and AllowedHostSuffixes.
	suffixClient, err := New(Config{
		AllowedHostSuffixes: []string{"gouv.fr"},
		EnableCookieJar:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	uA, _ := url.Parse("https://a.gouv.fr/")
	uB, _ := url.Parse("https://b.gouv.fr/")
	jar := suffixClient.httpClient.Jar
	jar.SetCookies(uA, []*http.Cookie{
		{Name: "TLD", Value: "evil", Domain: "fr"},
		{Name: "SFX", Value: "evil", Domain: "gouv.fr"},
		{Name: "HOST", Value: "good"},
	})
	if got := jar.Cookies(uB); len(got) != 0 {
		t.Fatalf("expected confined jar to block cookie tossing onto sibling b.gouv.fr, got %v", got)
	}
	if got := jar.Cookies(uA); len(got) != 1 || got[0].Name != "HOST" {
		t.Fatalf("expected only host-only cookie on a.gouv.fr, got %v", got)
	}

	// Default scheme ports normalize cleanly in sameOrigin.
	u1, _ := url.Parse("https://api.example.com/v1")
	u2, _ := url.Parse("https://api.example.com:443/v2")
	u3, _ := url.Parse("https://api.example.com:8443/v2")
	if !sameOrigin(u1, u2) {
		t.Fatal("expected https://host and https://host:443 to be same-origin")
	}
	if sameOrigin(u1, u3) {
		t.Fatal("expected https://host and https://host:8443 to be cross-origin")
	}
}
