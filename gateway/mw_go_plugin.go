package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"io/ioutil"
	"net/http"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/goplugin"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/httpctx"
	"github.com/TykTechnologies/tyk/internal/middleware"
	"github.com/TykTechnologies/tyk/pkg/errpack"
	"github.com/TykTechnologies/tyk/request"
)

var (
	ErrResponseSucceed = errpack.New(
		"response succeed",
		errpack.WithType(errpack.TypeDomain),
		errpack.WithLogLevel(logrus.TraceLevel),
	)
	ErrResponseErrorSent = errpack.New(
		"plugin error",
		errpack.WithType(errpack.TypeDomain),
		errpack.WithLogLevel(logrus.DebugLevel),
	)
)

// sentErrorResponseKey is the request context key for sentErrorResponse.
type sentErrorResponseKey struct{}

// sentErrorResponse carries an error response that was already written to the
// client by a middleware (e.g. a Go plugin rejecting the request with a 4xx/5xx)
// to the ErrorHandler, which records it in analytics but must not write a
// response itself (writeResponse=false). Only set when the request is recorded
// in detail.
var sentErrorResponse = httpctx.NewValue[*http.Response](sentErrorResponseKey{})

// customResponseWriter is a wrapper around standard http.ResponseWriter
// plus it tracks if response was sent and what status code was sent
type customResponseWriter struct {
	http.ResponseWriter
	responseSent   bool
	statusCodeSent int
	copyData       bool
	data           []byte
	dataLength     int64
	// sentHeader is a snapshot of the headers taken when they were written to
	// the client. Only taken when copyData is set (detailed recording).
	sentHeader http.Header
	// sniffPending is set while net/http may still add a sniffed Content-Type
	// to the headers sent to the client (no Content-Type set, no body yet).
	sniffPending bool
}

// snapshotSentHeader records the headers as they are written to the client,
// i.e. on the first WriteHeader or Write call.
func (w *customResponseWriter) snapshotSentHeader() {
	if !w.copyData || w.responseSent {
		return
	}
	w.sentHeader = w.ResponseWriter.Header().Clone()
	_, haveType := w.sentHeader[header.ContentType]
	w.sniffPending = !haveType && w.sentHeader.Get(header.TransferEncoding) == ""
}

// recordSniffedContentType mirrors net/http, which sets a sniffed Content-Type
// on the response when the handler did not set one and the body is not empty,
// so the recorded headers match the ones received by the client.
func (w *customResponseWriter) recordSniffedContentType(statusCode int, b []byte) {
	if !w.sniffPending || len(b) == 0 {
		return
	}
	w.sniffPending = false
	if !bodyAllowedForStatus(statusCode) {
		return
	}
	w.sentHeader.Set(header.ContentType, http.DetectContentType(b))
}

// bodyAllowedForStatus reports whether a given response status code permits a
// body. See RFC 7230, section 3.3 (same as the unexported net/http function).
func bodyAllowedForStatus(status int) bool {
	switch {
	case status >= 100 && status <= 199:
		return false
	case status == http.StatusNoContent:
		return false
	case status == http.StatusNotModified:
		return false
	}
	return true
}

func (w *customResponseWriter) Write(b []byte) (int, error) {
	w.snapshotSentHeader()
	w.responseSent = true
	if w.statusCodeSent == 0 {
		w.statusCodeSent = http.StatusOK // no WriteHeader was called so it will be set to StatusOK in actual ResponseWriter
	}
	w.recordSniffedContentType(w.statusCodeSent, b)

	// send actual data
	num, err := w.ResponseWriter.Write(b)

	// copy data sent
	if w.copyData {
		if w.data == nil {
			w.data = make([]byte, num)
			copy(w.data, b[:num])
		} else {
			w.data = append(w.data, b[:num]...)
		}
	}

	// count how many bytes we sent
	w.dataLength += int64(num)

	return num, err
}

func (w *customResponseWriter) WriteHeader(statusCode int) {
	w.snapshotSentHeader()
	w.responseSent = true
	w.statusCodeSent = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *customResponseWriter) Flush() {
	// headers are sent without a body, net/http won't sniff a Content-Type
	w.sniffPending = false
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *customResponseWriter) getHttpResponse(r *http.Request) *http.Response {
	// craft response on the fly for analytics
	httpResponse := &http.Response{
		Status:        http.StatusText(w.statusCodeSent),
		StatusCode:    w.statusCodeSent,
		Header:        w.ResponseWriter.Header(), // TODO: worth to think about trailer headers
		Proto:         r.Proto,
		ProtoMajor:    r.ProtoMajor,
		ProtoMinor:    r.ProtoMinor,
		Request:       r,
		ContentLength: w.dataLength,
	}
	if w.copyData {
		httpResponse.Body = ioutil.NopCloser(bytes.NewReader(w.data))
	}

	return httpResponse
}

// GoPluginMiddleware is a generic middleware that will execute Go-plugin code before continuing
type GoPluginMiddleware struct {
	*BaseMiddleware

	Path           string // path to .so file
	SymbolName     string // function symbol to look up
	handler        http.HandlerFunc
	logger         *logrus.Entry
	successHandler *SuccessHandler // to record analytics
	Meta           apidef.GoPluginMeta
	APILevel       bool
}

func (m *GoPluginMiddleware) Name() string {
	return "GoPluginMiddleware: " + m.Path + ":" + m.SymbolName
}

func (m *GoPluginMiddleware) EnabledForSpec() bool {
	// global go plugins
	if m.Path != "" && m.SymbolName != "" {
		m.loadPlugin()
		return true
	}

	// per path go plugins
	for _, version := range m.Spec.VersionData.Versions {
		for _, p := range version.ExtendedPaths.GoPlugin {
			if !p.Disabled {
				return true
			}
		}
	}

	return false
}

// loadPlugin loads the plugin file from m.Path, it will try
// converting it to the tyk version aware format: {plugin_name}_{tyk_version}_{os}_{arch}.so
// if the file doesn't exist then it will again but with a gw version that is not prefixed by 'v'
// later, it will try with m.path which can be {plugin_name}.so
func (m *GoPluginMiddleware) loadPlugin() bool {
	m.logger = log.WithFields(logrus.Fields{
		"mwPath":       m.Path,
		"mwSymbolName": m.SymbolName,
	})

	if m.handler != nil {
		m.logger.Info("Go-plugin middleware is already initialized")
		return true
	}

	// try to load plugin
	var err error

	newPath, err := goplugin.GetPluginFileNameToLoad(goplugin.FileSystemStorage{}, m.Path)
	if err != nil {
		m.logger.WithError(err).Error("plugin file not found")
		return false
	}
	if m.Path != newPath {
		m.Path = newPath
	}

	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
			m.logger.WithError(err).Error("Recovered from panic while loading Go-plugin")
		}
	}()

	if m.handler, err = goplugin.GetHandler(m.Path, m.SymbolName); err != nil {
		m.logger.WithError(err).Error("Could not load Go-plugin")
		return false
	}

	// to record 2XX hits in analytics
	m.successHandler = &SuccessHandler{BaseMiddleware: m.BaseMiddleware.Copy()}
	return true
}

func (m *GoPluginMiddleware) goPluginFromRequest(r *http.Request) (*GoPluginMiddleware, bool) {
	version, _ := m.Spec.Version(r)
	versionPaths := m.Spec.RxPaths[version.Name]

	found, perPathPerMethodGoPlugin := m.Spec.CheckSpecMatchesStatus(r, versionPaths, GoPlugin)
	if !found {
		return nil, false
	}
	return perPathPerMethodGoPlugin.(*GoPluginMiddleware), found
}
func (m *GoPluginMiddleware) ProcessRequest(w http.ResponseWriter, r *http.Request, conf interface{}) (err error, respCode int) {
	handler, logger, successHandler, shouldSkip := m.resolvePluginHandler(r)
	if shouldSkip {
		return nil, http.StatusOK
	}

	if handler == nil {
		return errors.New(http.StatusText(http.StatusInternalServerError)), http.StatusInternalServerError
	}

	rw, ms, err := m.executePluginHandler(w, r, handler, logger)
	if err != nil {
		return err, http.StatusInternalServerError
	}

	return m.handlePluginResponse(r, rw, ms, logger, successHandler)
}

func (m *GoPluginMiddleware) resolvePluginHandler(r *http.Request) (
	handler func(http.ResponseWriter, *http.Request),
	logger *logrus.Entry,
	successHandler *SuccessHandler,
	shouldSkip bool,
) {
	logger = m.logger
	handler = m.handler
	successHandler = m.successHandler

	if !m.APILevel {
		if pluginMw, found := m.goPluginFromRequest(r); found {
			logger = pluginMw.logger
			handler = pluginMw.handler
			successHandler = &SuccessHandler{BaseMiddleware: m.BaseMiddleware.Copy()}
			return handler, logger, successHandler, false
		}
		return nil, nil, nil, true
	}

	// Skip on self-looped requests for MCP proxies to prevent multiple executions
	// during VEM chain traversal (see mw_auth_key.go:124 for similar pattern)
	if m.Spec.IsMCP() && httpctx.IsSelfLooping(r) {
		return nil, nil, nil, true
	}

	return handler, logger, successHandler, false
}

func (m *GoPluginMiddleware) executePluginHandler(
	w http.ResponseWriter,
	r *http.Request,
	handler func(http.ResponseWriter, *http.Request),
	logger *logrus.Entry,
) (*customResponseWriter, float64, error) {
	var err error

	// make sure tyk recover in case Go-plugin function panics
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
			logger.WithError(err).Error("Recovered from panic while running Go-plugin middleware func")
		}
	}()

	// make sure request's body can be re-read again
	nopCloseRequestBody(r)

	// wrap ResponseWriter to check if response was sent
	rw := &customResponseWriter{
		ResponseWriter: w,
		copyData:       recordDetail(r, m.Spec),
	}

	// call Go-plugin function
	t1 := time.Now()
	m.Spec.injectIntoReqContext(r)
	handler(rw, r)

	if err := m.applySessionPolicies(r); err != nil {
		return nil, 0, err
	}

	// calculate latency
	ms := DurationToMillisecond(time.Since(t1))
	logger.WithField("ms", ms).Debug("Go-plugin request processing took")

	return rw, ms, err
}

func (m *GoPluginMiddleware) applySessionPolicies(r *http.Request) error {
	session := ctxGetSession(r)
	if session == nil {
		return nil
	}

	if err := m.ApplyPolicies(session); err != nil {
		m.Logger().WithError(err).Error("Could not apply policy to session")
		return errors.New(http.StatusText(http.StatusInternalServerError))
	}

	return nil
}

func (m *GoPluginMiddleware) handlePluginResponse(
	r *http.Request,
	rw *customResponseWriter,
	ms float64,
	logger *logrus.Entry,
	successHandler *SuccessHandler,
) (error, int) {
	// check if response was sent
	if !rw.responseSent {
		return nil, http.StatusOK
	}

	// check if response code was an error one
	if rw.statusCodeSent >= http.StatusBadRequest {
		return m.handleErrorResponse(r, rw, logger)
	}

	// record 2XX to analytics
	successHandler.RecordHit(r, analytics.Latency{
		Total:    int64(ms),
		Upstream: 0,
		Gateway:  int64(ms),
	}, rw.statusCodeSent, rw.getHttpResponse(r), false)

	// no need to continue passing this request down to reverse proxy
	return ErrResponseSucceed, middleware.StatusRespond
}

func (m *GoPluginMiddleware) handleErrorResponse(
	r *http.Request,
	rw *customResponseWriter,
	logger *logrus.Entry,
) (error, int) {
	err := fmt.Errorf("plugin function sent error response code: %d", rw.statusCodeSent)
	logger = logger.WithField("status_code", rw.statusCodeSent)

	fireAuthFailure := func() {
		m.Base().FireEvent(EventAuthFailure, EventKeyFailureMeta{
			EventMetaDefault: EventMetaDefault{
				Message:            "Auth Failure",
				OriginatingRequest: EncodeRequestToEvent(r),
			},
			Path:   r.URL.Path,
			Origin: request.RealIP(r),
			Key:    "n/a",
		})
	}

	switch rw.statusCodeSent {
	case http.StatusUnauthorized:
		logger.Error("Authentication error in Go-plugin middleware func")
		fireAuthFailure()
	case http.StatusForbidden:
		logger.Error("Authorization error in Go-plugin middleware func")
		fireAuthFailure()
	default:
		// Non-auth errors (other 4xx/5xx): base middleware will report this error to analytics if needed
		logger.WithError(err).Error("Failed to process request with Go-plugin middleware func")
	}

	if rw.responseSent {
		err = fmt.Errorf("%w: %w", ErrResponseErrorSent, err)

		// The plugin wrote the error response itself, so the ErrorHandler won't
		// write one and has nothing to record. Hand over what the client got
		// (status, headers, body) for the analytics RawResponse (TT-18239).
		if rw.copyData {
			res := rw.getHttpResponse(r)
			if rw.sentHeader != nil {
				// headers as they were written to the client
				res.Header = rw.sentHeader
			} else {
				// the live header map can still change after this point
				res.Header = res.Header.Clone()
			}
			sentErrorResponse.Set(r, res)
		}
	}

	return err, rw.statusCodeSent
}
