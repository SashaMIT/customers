package route

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-kit/kit/metrics"
	"github.com/moov-io/base/log"
)

// To avoid changes into base/http.Wrap and its dependencies (Fed, Watchman,
// ...) base/http.Wrap code is duplicated here. When we rewrite Customers
// routing based on templater we will get rid of this code. Agree? Thoughts?

// ResponseWriter implements Go's standard library http.ResponseWriter to complete HTTP requests
type ResponseWriter struct {
	http.ResponseWriter

	start   time.Time
	request *http.Request
	metric  metrics.Histogram

	headersWritten bool // set on WriteHeader

	log log.Logger
}

// WriteHeader sends an HTTP response header with the provided status code, records response duration,
// and optionally records the HTTP metadata in a go-kit log.Logger
func (w *ResponseWriter) WriteHeader(code int) {
	if w == nil || w.headersWritten {
		return
	}
	w.headersWritten = true

	// Headers
	SetAccessControlAllowHeaders(w, w.request.Header.Get("Origin"))
	defer w.ResponseWriter.WriteHeader(code)

	// Record route timing
	diff := time.Since(w.start)
	if w.metric != nil {
		w.metric.Observe(diff.Seconds())
	}

	// Skip Go's content sniff here to speed up response timing for client
	if w.ResponseWriter.Header().Get("Content-Type") == "" {
		w.ResponseWriter.Header().Set("Content-Type", "text/plain")
		w.ResponseWriter.Header().Set("X-Content-Type-Options", "nosniff")
	}

	if requestID := GetRequestID(w.request); requestID != "" && w.log != nil {
		w.log.With(log.Fields{
			"method":    log.String(w.request.Method),
			"path":      log.String(w.request.URL.Path),
			"status":    log.String(strconv.Itoa(code)),
			"duration":  log.String(diff.String()),
			"requestID": log.String(requestID),
		})
	}
}

// Wrap returns a ResponseWriter usable by applications. No parts of the Request are inspected or ResponseWriter modified.
func Wrap(logger log.Logger, m metrics.Histogram, w http.ResponseWriter, r *http.Request) *ResponseWriter {
	now := time.Now()
	return &ResponseWriter{
		ResponseWriter: w,
		start:          now,
		request:        r,
		metric:         m,
		log:            logger,
	}
}

// CORSAllowedOriginsEnv is a comma-separated list of exact Origins permitted for
// credentialed CORS. Example: "https://moov.io,https://dashboard.moov.io".
// Localhost (http://localhost:<port>) remains allowed for development.
//
// Temporary Customers-local allowlist until moov-io/base#509 lands and is bumped here.
const CORSAllowedOriginsEnv = "MOOV_CORS_ALLOW_ORIGINS"

var (
	corsAllowlistOnce sync.Once
	corsAllowlist     map[string]struct{}
)

func loadCORSAllowlist() map[string]struct{} {
	corsAllowlistOnce.Do(func() {
		corsAllowlist = make(map[string]struct{})
		for _, part := range strings.Split(os.Getenv(CORSAllowedOriginsEnv), ",") {
			origin := strings.TrimSpace(part)
			if origin != "" {
				corsAllowlist[origin] = struct{}{}
			}
		}
	})
	return corsAllowlist
}

// ResetCORSAllowlistForTest clears the cached allowlist. Intended for tests only.
func ResetCORSAllowlistForTest() {
	corsAllowlistOnce = sync.Once{}
	corsAllowlist = nil
}

func originAllowedForCORS(origin string) bool {
	if origin == "" {
		return false
	}
	if strings.HasPrefix(origin, "http://localhost:") {
		return true
	}
	_, ok := loadCORSAllowlist()[origin]
	return ok
}

// SetAccessControlAllowHeaders writes Access-Control-Allow-* headers only for
// allowlisted Origins. Do not call moov-io/base's reflector until it gains an
// allowlist (base#509).
func SetAccessControlAllowHeaders(w http.ResponseWriter, origin string) {
	if !originAllowedForCORS(origin) {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PATCH,DELETE,OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Cookie,X-User-Id,X-Request-Id,Content-Type")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

// GetRequestID returns the Moov header value for request IDs
func GetRequestID(r *http.Request) string {
	return r.Header.Get("X-Request-Id")
}
