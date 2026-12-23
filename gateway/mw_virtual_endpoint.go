package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/internal/assetloader"
	"github.com/TykTechnologies/tyk/internal/middleware"
	"github.com/TykTechnologies/tyk/user"
)

// RequestObject is marshalled to JSON string and passed into JSON middleware
type RequestObject struct {
	Headers map[string][]string
	Body    string
	URL     string
	Params  map[string][]string
	Scheme  string
}

type ResponseObject struct {
	Body    string
	Headers map[string]string
	Code    int
}

type VMResponseObject struct {
	Response    ResponseObject
	SessionMeta map[string]interface{}
}

// VirtualEndpoint is a generic middleware that will execute JS code before continuing
type VirtualEndpoint struct {
	*BaseMiddleware

	sh SuccessHandler
}

func (d *VirtualEndpoint) Name() string {
	return "VirtualEndpoint"
}

// loadVirtualEndpointScript reads the script file behind meta through the
// confined JSAssetLoader, logging failures itself. A rejected path is logged
// without the error, which would otherwise reveal the host filesystem layout.
func (gw *Gateway) loadVirtualEndpointScript(meta *apidef.VirtualMeta, logger *logrus.Entry, readFailure string) ([]byte, bool) {
	data, err := gw.JSAssetLoader.Load(meta.FunctionSourceURI)
	if errors.Is(err, assetloader.ErrPathRejected) {
		logger.Warning("Virtual endpoint script path rejected: it must point inside middleware_path")
		return nil, false
	}

	logger.Debug("Loading JS Endpoint File: ", meta.FunctionSourceURI)

	if err != nil {
		message := "Failed to open Endpoint JS"
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) && pathErr.Op == "read" {
			message = readFailure
		}

		logger.WithError(err).Error(message)
		return nil, false
	}

	return data, true
}

func (gw *Gateway) preLoadVirtualMetaCode(meta *apidef.VirtualMeta, j *JSVM) {
	// the only call site uses (&foo, &bar) so meta and j won't be
	// nil.
	var src interface{}
	switch meta.FunctionSourceType {
	case apidef.UseFile:
		data, ok := gw.loadVirtualEndpointScript(meta, j.Log, "Could not load virtual endpoint JS")
		if !ok {
			return
		}
		src = data
	case apidef.UseBlob:
		if gw.GetConfig().DisableVirtualPathBlobs {
			j.Log.Error("[JSVM] Blobs not allowed on this node")
			return
		}

		j.Log.Debug("Loading JS blob")
		js, err := base64.StdEncoding.DecodeString(meta.FunctionSourceURI)
		if err != nil {
			j.Log.WithError(err).Error("Failed to load blob JS")
			return
		}
		src = js
	default:
		j.Log.Error("Type must be either file or blob (base64)!")
		return
	}
	if _, err := j.VM.Run(src); err != nil {
		j.Log.WithError(err).Error("Could not load virtual endpoint JS")
	}
}

func (gw *Gateway) preLoadVirtualMetaCodeGoja(meta *apidef.VirtualMeta, j *GojaJSVM) {
	var src string
	switch meta.FunctionSourceType {
	case apidef.UseFile:
		data, ok := gw.loadVirtualEndpointScript(meta, j.Log, "Failed to open Endpoint JS")
		if !ok {
			return
		}
		src = string(data)
	case apidef.UseBlob:
		if gw.GetConfig().DisableVirtualPathBlobs {
			j.Log.Error("[JSVM] Blobs not allowed on this node")
			return
		}
		j.Log.Debug("Loading JS blob")
		js, err := base64.StdEncoding.DecodeString(meta.FunctionSourceURI)
		if err != nil {
			j.Log.WithError(err).Error("Failed to load blob JS")
			return
		}
		src = string(js)
	default:
		j.Log.Error("Type must be either file or blob (base64)!")
		return
	}
	if err := j.LoadScript(src); err != nil {
		j.Log.WithError(err).Error("Could not load virtual endpoint JS")
	}
}

func (d *VirtualEndpoint) Init() {
	d.sh = SuccessHandler{d.BaseMiddleware}
}

func (d *VirtualEndpoint) EnabledForSpec() bool {
	if !d.Spec.GlobalConfig.EnableJSVM {
		return false
	}

	return d.Spec.hasVirtualEndpoint()
}

func (d *VirtualEndpoint) getMetaFromRequest(r *http.Request) *apidef.VirtualMeta {
	version, _ := d.Spec.Version(r)
	versionPaths := d.Spec.RxPaths[version.Name]
	found, meta := d.Spec.CheckSpecMatchesStatus(r, versionPaths, VirtualPath)
	if !found {
		return nil
	}

	vmeta, ok := meta.(*apidef.VirtualMeta)
	if !ok {
		return nil
	}

	return vmeta
}

func (d *VirtualEndpoint) ServeHTTPForCache(w http.ResponseWriter, r *http.Request, vmeta *apidef.VirtualMeta) (*http.Response, error) {
	t1 := time.Now()
	if vmeta == nil {
		if vmeta = d.getMetaFromRequest(r); vmeta == nil {
			return nil, errors.New("no request info")
		}
	}

	// Create the proxy object
	originalBody, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read request body: %w", err)
	}
	defer r.Body.Close()

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	requestData := RequestObject{
		Headers: r.Header,
		Body:    string(originalBody),
		URL:     r.URL.String(),
		Scheme:  scheme,
	}

	// We need to copy the body _back_ for the decode
	r.Body = io.NopCloser(bytes.NewReader(originalBody))
	parseForm(r)
	requestData.Params = r.Form

	requestAsJson, err := json.Marshal(requestData)
	if err != nil {
		return nil, fmt.Errorf("failed to encode request object for virtual endpoint: %w", err)
	}

	// Encode the configuration data too
	specAsJson := specToJson(d.Spec)

	session := new(user.SessionState)

	// Encode the session object (if not a pre-process)
	if vmeta.UseSession {
		session = ctxGetSession(r)
	}

	sessionAsJson, err := json.Marshal(session)
	if err != nil {
		return nil, fmt.Errorf("failed to encode session for VM: %w", err)
	}

	// Run the middleware
	expr := vmeta.ResponseFunctionName + `(` + string(requestAsJson) + `, ` + string(sessionAsJson) + `, ` + specAsJson + `);`
	d.Logger().Debug("Running: ", vmeta.ResponseFunctionName)

	runner := d.Spec.GetJSRunner()
	if runner == nil {
		return nil, errors.New("JSVM isn't initialized")
	}
	returnDataStr, err := runner.Run(expr)
	if err != nil {
		return nil, fmt.Errorf("failed to run JS middleware: %w", err)
	}

	// Decode the return object
	newResponseData := VMResponseObject{}
	if err := json.Unmarshal([]byte(returnDataStr), &newResponseData); err != nil {
		d.Logger().WithError(err).WithField("return_data", returnDataStr).Errorf("Failed to decode virtual endpoint response data on return from VM")
		return nil, fmt.Errorf("failed to decode virtual endpoint response: %w", err)
	}

	// Save the sesison data (if modified)
	if vmeta.UseSession {
		newMeta := newResponseData.SessionMeta
		if !reflect.DeepEqual(session.MetaData, newMeta) {
			session.MetaData = newMeta
			ctxSetSession(r, session, true, d.Gw.GetConfig().HashKeys)
		}
	}

	copiedResponse := d.Gw.forceResponse(w, r, &newResponseData, d.Spec, session, false, d.Logger())
	ms := DurationToMillisecond(time.Since(t1))
	d.Logger().Debug("JSVM Virtual Endpoint execution took: (ms) ", ms)

	// Skip recording intermediate VEM hits for MCP requests — the final
	// SuccessHandler/ErrorHandler records the hit with proper MCPStats.
	// Without this guard, each VEM continuation step produces a non-MCP
	// analytics record that leaks internal routing paths into the endpoints table.
	if copiedResponse != nil && !d.Spec.IsMCP() {
		logRequest := d.Spec.PrepareRequestToLogShallowClone(r)
		d.sh.RecordHit(
			logRequest,
			analytics.Latency{Total: int64(ms), Upstream: 0, Gateway: int64(ms)},
			copiedResponse.StatusCode,
			copiedResponse,
			false,
		)
	}

	return copiedResponse, nil
}

func (gw *Gateway) forceResponse(
	w http.ResponseWriter,
	r *http.Request,
	newResponseData *VMResponseObject,
	spec *APISpec,
	session *user.SessionState,
	isPre bool,
	logger *logrus.Entry,
) *http.Response {
	responseMessage := []byte(newResponseData.Response.Body)

	// Create an http.Response object so we can send it tot he cache middleware
	newResponse := new(http.Response)
	newResponse.Header = make(map[string][]string)

	requestTime := time.Now().UTC().Format(http.TimeFormat)
	ignoreCanonical := gw.GetConfig().IgnoreCanonicalMIMEHeaderKey
	for header, value := range newResponseData.Response.Headers {
		setCustomHeader(newResponse.Header, header, value, ignoreCanonical)
	}

	newResponse.ContentLength = int64(len(responseMessage))
	newResponse.Body = nopCloser{
		ReadSeeker: bytes.NewReader(responseMessage),
	}
	newResponse.StatusCode = newResponseData.Response.Code
	newResponse.Proto = r.Proto
	newResponse.ProtoMajor = r.ProtoMajor
	newResponse.ProtoMinor = r.ProtoMinor
	newResponse.Header.Set("Server", "tyk")
	newResponse.Header.Set("Date", requestTime)

	// Check if it is a loop
	loc := newResponse.Header.Get("Location")
	if (newResponse.StatusCode == 301 || newResponse.StatusCode == 302) && strings.HasPrefix(loc, "tyk://") {
		loopURL, err := url.Parse(newResponse.Header.Get("Location"))
		if err != nil {
			logger.WithError(err).WithField("loop", loc).Error("Failed to parse loop url")
		} else {
			ctxSetOrigRequestURL(r, r.URL)
			r.URL = loopURL
		}

		return nil
	}

	if !isPre {
		// Handle response middleware
		if _, err := handleResponseChain(spec.ResponseChain, w, newResponse, r, session); err != nil {
			logger.WithError(err).Error("Response chain failed! ")
		}
	}

	gw.handleForcedResponse(w, newResponse, session, spec)

	// Record analytics
	return newResponse
}

// loggableMeta drops the script path from meta when the loader rejects it.
func (d *VirtualEndpoint) loggableMeta(meta *apidef.VirtualMeta) *apidef.VirtualMeta {
	if meta.FunctionSourceType != apidef.UseFile {
		return meta
	}

	if _, err := d.Gw.JSAssetLoader.ResolvePath(meta.FunctionSourceURI); !errors.Is(err, assetloader.ErrPathRejected) {
		return meta
	}

	redacted := *meta
	redacted.FunctionSourceURI = ""
	return &redacted
}

// ProcessRequest will run any checks on the request on the way through the system, return an error to have the chain fail
func (d *VirtualEndpoint) ProcessRequest(w http.ResponseWriter, r *http.Request, _ interface{}) (error, int) {
	vmeta := d.getMetaFromRequest(r)
	if vmeta == nil {
		// nothing can be done here, reply with 200 to allow proxy to target
		return nil, http.StatusOK
	}

	if _, err := d.ServeHTTPForCache(w, r, vmeta); err != nil {
		message := "Error during virtual endpoint execution. Contact Administrator for more details."
		d.Logger().WithError(err).WithField("vmeta", d.loggableMeta(vmeta)).Error(message)

		if vmeta.ProxyOnError {
			return nil, http.StatusOK
		}

		return errors.New(message), http.StatusInternalServerError
	}

	return nil, middleware.StatusRespond
}

func (d *VirtualEndpoint) HandleResponse(rw http.ResponseWriter, res *http.Response, ses *user.SessionState) {
	// Externalising this from the MW so we can re-use it elsewhere
	d.Gw.handleForcedResponse(rw, res, ses, d.Spec)
}

func (gw *Gateway) handleForcedResponse(rw http.ResponseWriter, res *http.Response, ses *user.SessionState, spec *APISpec) {
	defer res.Body.Close()

	// Close connections
	if spec.GlobalConfig.CloseConnections {
		res.Header.Set("Connection", "close")
	}

	gw.limitHeaderFactory(res.Header).SendQuotas(ses, spec.APIID)

	copyHeader(rw.Header(), res.Header, gw.GetConfig().IgnoreCanonicalMIMEHeaderKey)

	rw.WriteHeader(res.StatusCode)
	io.Copy(rw, res.Body)
}
