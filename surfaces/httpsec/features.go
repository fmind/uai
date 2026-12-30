package httpsec

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fmind/uai"
)

// LifecycleHeaders returns an opt-in HTTP middleware emitting RFC 9745
// Deprecation, RFC 8594 Sunset, and optional RFC 8288 rel="sunset" Link
// headers. When all arguments are zero, it returns a pass-through middleware.
func LifecycleHeaders(deprecation, sunset time.Time, sunsetLink string) (func(http.Handler) http.Handler, error) {
	link := strings.TrimSpace(sunsetLink)
	if link != "" {
		if err := validateSunsetLink(link); err != nil {
			return nil, err
		}
	}
	if deprecation.IsZero() && sunset.IsZero() && link == "" {
		return func(next http.Handler) http.Handler { return next }, nil
	}
	var depVal, sunsetVal, linkVal string
	if !deprecation.IsZero() {
		depVal = "@" + strconv.FormatInt(deprecation.UTC().Unix(), 10)
	}
	if !sunset.IsZero() {
		sunsetVal = sunset.UTC().Format(http.TimeFormat)
	}
	if link != "" {
		linkVal = fmt.Sprintf(`<%s>; rel="sunset"`, link)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if depVal != "" {
				w.Header().Set("Deprecation", depVal)
			}
			if sunsetVal != "" {
				w.Header().Set("Sunset", sunsetVal)
			}
			if linkVal != "" {
				w.Header().Add("Link", linkVal)
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

func validateSunsetLink(raw string) error {
	for _, r := range raw {
		if r <= 0x20 || r == 0x7F || r == '<' || r == '>' || r == '"' || r == ';' {
			return uai.UsageError("invalid sunset link URL")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return uai.UsageError("invalid sunset link URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return uai.UsageError("sunset link URL must use http or https scheme")
	}
	return nil
}

// PublicCacheMiddleware returns an opt-in middleware applying a default
// Cache-Control: public, max-age=<secs> header to successful unauthenticated
// GET/HEAD responses when the inner handler has not set Cache-Control.
// Authenticated responses (Authorization header or Principal in context) are
// never marked publicly cacheable.
func PublicCacheMiddleware(maxAge time.Duration) func(http.Handler) http.Handler {
	secs := int(maxAge.Seconds())
	if secs <= 0 {
		return nil
	}
	ccValue := fmt.Sprintf("public, max-age=%d", secs)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.Header.Get("Authorization") != "" {
				next.ServeHTTP(w, r)
				return
			}
			if _, hasPrincipal := PrincipalFromContext(r.Context()); hasPrincipal {
				next.ServeHTTP(w, r)
				return
			}
			cw := &publicCacheWriter{ResponseWriter: w, req: r, ccValue: ccValue}
			next.ServeHTTP(cw, r)
		})
	}
}

type publicCacheWriter struct {
	http.ResponseWriter

	req     *http.Request
	ccValue string
	wrote   bool
}

func (w *publicCacheWriter) WriteHeader(status int) {
	w.maybeSetCacheControl(status)
	w.ResponseWriter.WriteHeader(status)
}

func (w *publicCacheWriter) Write(p []byte) (int, error) {
	w.maybeSetCacheControl(http.StatusOK)
	return w.ResponseWriter.Write(p)
}

func (w *publicCacheWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *publicCacheWriter) maybeSetCacheControl(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if status < 200 || status >= 300 {
		return
	}
	if _, hasPrincipal := PrincipalFromContext(w.req.Context()); hasPrincipal {
		return
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", w.ccValue)
	}
}
