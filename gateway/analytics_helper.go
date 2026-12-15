package gateway

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"

	"github.com/felixge/httpsnoop"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/user"
)

const obfuscationToken = "***"

// sentHeaderSnapshot returns a copy of the headers currently set on w, to be
// taken right before the status line and headers are written to the client.
// Headers set on the ResponseWriter by request-phase middleware (CORS,
// version/expiry headers, rate limit headers, custom plugins, ...) are only
// present on w, never on the upstream/cached *http.Response, so this snapshot is
// what makes them part of the analytics RawResponse.
//
// It returns nil when the response is not recorded in detail, so no extra
// allocations are made for requests that do not need it.
func sentHeaderSnapshot(w http.ResponseWriter, r *http.Request, spec *APISpec) http.Header {
	if w == nil || !recordDetail(r, spec) {
		return nil
	}

	return w.Header().Clone()
}

// sentHeaderRecorder holds a snapshot of the response headers taken when they
// were first written to the client. See captureSentHeader.
type sentHeaderRecorder struct {
	captured bool
	header   http.Header
}

// Header returns the captured headers, or nil when nothing was written through
// the wrapped writer (or the recorder is nil).
func (s *sentHeaderRecorder) Header() http.Header {
	if s == nil || !s.captured {
		return nil
	}
	return s.header
}

// captureSentHeader wraps w so that a snapshot of w.Header() is taken the
// first time the headers are written to the client (WriteHeader, Write,
// ReadFrom or Flush). It is meant for code paths with several ways of writing
// a response, where the recorded response is built separately from what is
// written to w (e.g. the ErrorHandler).
//
// When the response is not recorded in detail, w is returned unchanged and the
// returned recorder is nil. httpsnoop preserves the optional interfaces
// implemented by w (Flusher, Hijacker, ReaderFrom, Pusher).
func captureSentHeader(w http.ResponseWriter, r *http.Request, spec *APISpec) (http.ResponseWriter, *sentHeaderRecorder) {
	if w == nil || !recordDetail(r, spec) {
		return w, nil
	}

	rec := &sentHeaderRecorder{}
	snapshot := func() {
		if rec.captured {
			return
		}
		rec.captured = true
		rec.header = w.Header().Clone()
	}

	wrapped := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(code int) {
				snapshot()
				next(code)
			}
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(b []byte) (int, error) {
				snapshot()
				return next(b)
			}
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(src io.Reader) (int64, error) {
				snapshot()
				return next(src)
			}
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() {
				snapshot()
				next()
			}
		},
	})

	return wrapped, rec
}

// writeRawResponse writes the wire format of res to dst. When sentHeader is
// not nil it is used as the header set instead of res.Header. res is not
// modified: a shallow copy carries the replaced header.
func writeRawResponse(dst io.Writer, res *http.Response, sentHeader http.Header) error {
	if sentHeader == nil {
		return res.Write(dst)
	}

	recorded := *res
	recorded.Header = sentHeader

	return recorded.Write(dst)
}

func getRawRequest(r *http.Request, spec *APISpec) string {
	var wireFormatReq bytes.Buffer

	var originalHeaders http.Header
	if !spec.GlobalConfig.AnalyticsConfig.AllowUnsafeDetailedLogs {
		originalHeaders = obfuscateAuthorizationHeaders(r, spec)
		defer func() {
			r.Header = originalHeaders
		}()
	}

	_ = r.Write(&wireFormatReq) //nolint:errcheck
	rawRequest := base64.StdEncoding.EncodeToString(wireFormatReq.Bytes())

	return rawRequest
}

func obfuscateAuthorizationHeaders(r *http.Request, spec *APISpec) http.Header {
	original := r.Header.Clone()
	authNames := make([]string, 0)

	addAuthHeader := func(config apidef.AuthConfig) {
		if config.DisableHeader {
			return
		}

		name := config.AuthHeaderName
		if name == "" {
			name = header.Authorization
		}
		authNames = append(authNames, http.CanonicalHeaderKey(name))
	}

	addAuthHeader(spec.Auth)

	for _, authConfig := range spec.AuthConfigs {
		addAuthHeader(authConfig)
	}

	for _, authName := range authNames {
		if _, ok := r.Header[authName]; ok {
			r.Header.Set(authName, obfuscationToken)
		}
	}

	return original
}

func recordDetail(r *http.Request, spec *APISpec) bool {
	// when streaming in grpc, we do not record the request
	if httputil.IsStreamingRequest(r) {
		return false
	}

	return recordDetailUnsafe(r, spec)
}

func recordDetailUnsafe(r *http.Request, spec *APISpec) bool {
	if spec.EnableDetailedRecording {
		return true
	}

	if session := ctxGetSession(r); session != nil {
		if session.EnableDetailedRecording || session.EnableDetailRecording { // nolint:staticcheck // Deprecated DetailRecording
			return true
		}
	}

	// decide based on org session.
	if spec.GlobalConfig.EnforceOrgDataDetailLogging {
		session, ok := r.Context().Value(ctx.OrgSessionContext).(*user.SessionState)
		if ok && session != nil {
			return session.EnableDetailedRecording || session.EnableDetailRecording // nolint:staticcheck // Deprecated DetailRecording
		}
	}

	// no org session found, use global config
	return spec.GlobalConfig.AnalyticsConfig.EnableDetailedRecording
}
