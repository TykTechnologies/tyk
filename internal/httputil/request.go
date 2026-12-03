package httputil

import (
	"net/http"

	"github.com/TykTechnologies/tyk/header"
)

// TransferEncoding gets the header value from the request.
func TransferEncoding(req *http.Request) string {
	for _, val := range req.TransferEncoding {
		if val != "" {
			return val
		}
	}
	return ""
}

// HasTransferEncoding returns true if a transfer encoding header is present.
func HasTransferEncoding(req *http.Request) bool {
	return TransferEncoding(req) != ""
}

// RequestScheme returns the scheme of the request. It checks the X-Forwarded-Proto
// header first, then falls back to the TLS connection state.
func RequestScheme(r *http.Request) string {
	if proto := r.Header.Get(header.XForwardProto); proto != "" {
		return proto
	}
	if r.TLS == nil {
		return "http"
	}
	return "https"
}

// IsCORSPreflightRequest function determines if an HTTP request is a CORS preflight request.
// It returns true if the request's method is OPTIONS and the Access-Control-Request-Method header is present
// and not empty, which are the conditions for a standard preflight request. Otherwise, it returns false.
func IsCORSPreflightRequest(r *http.Request) bool {
	return r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
}

// ForwardedScheme returns the scheme the client used to reach the Gateway.
// A TLS connection is always "https", whatever the headers say, so a client
// cannot downgrade the URLs it is sent. Behind a TLS-terminating proxy the
// connection is plain HTTP, so the last X-Forwarded-Proto hop is used. The
// header is parsed like a trusted proxy's: values are case-insensitive, and
// when any hop is not "http" or "https" the whole header is ignored.
func ForwardedScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if scheme, err := validatedProxyHeader(r.Header.Values(header.XForwardProto), true); err == nil && scheme != "" {
		return scheme
	}
	return "http"
}
