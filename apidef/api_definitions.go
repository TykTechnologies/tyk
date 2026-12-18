package apidef

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"text/template"
	"time"

	"github.com/clbanning/mxj"
	"github.com/lonelycode/osin"
	"golang.org/x/oauth2"

	"github.com/TykTechnologies/graphql-go-tools/pkg/execution/datasource"
	"github.com/TykTechnologies/storage/persistent/model"

	"github.com/TykTechnologies/tyk/internal/event"
	internalhttputil "github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/mcpadapter"
	"github.com/TykTechnologies/tyk/internal/reflect"
	"github.com/TykTechnologies/tyk/internal/service/gojsonschema"
	tyktime "github.com/TykTechnologies/tyk/internal/time"
	"github.com/TykTechnologies/tyk/internal/uuid"
	"github.com/TykTechnologies/tyk/regexp"
)

type AuthProviderCode string
type SessionProviderCode string
type StorageEngineCode string

// TykEvent is an alias maintained for backwards compatibility.
type TykEvent = event.Event

// TykEventHandlerName is an alias maintained for backwards compatibility.
type TykEventHandlerName = event.HandlerName

type EndpointMethodAction string
type SourceMode string

type MiddlewareDriver string
type IdExtractorSource string
type IdExtractorType string
type AuthTypeEnum string
type RoutingTriggerOnType string

type SubscriptionType string

type IDExtractor interface{}

const (
	NoAction EndpointMethodAction = "no_action"
	Reply    EndpointMethodAction = "reply"

	UseBlob SourceMode = "blob"
	UseFile SourceMode = "file"

	RequestXML  RequestInputType = "xml"
	RequestJSON RequestInputType = "json"

	OttoDriver       MiddlewareDriver = "otto"
	JavaScriptDriver MiddlewareDriver = "javascript"
	PythonDriver     MiddlewareDriver = "python"
	LuaDriver        MiddlewareDriver = "lua"
	GrpcDriver       MiddlewareDriver = "grpc"
	GoPluginDriver   MiddlewareDriver = "goplugin"

	BodySource        IdExtractorSource = "body"
	HeaderSource      IdExtractorSource = "header"
	QuerystringSource IdExtractorSource = "querystring"
	FormSource        IdExtractorSource = "form"

	ValueExtractor IdExtractorType = "value"
	XPathExtractor IdExtractorType = "xpath"
	RegexExtractor IdExtractorType = "regex"

	// For multi-type auth
	AuthTypeNone  AuthTypeEnum = ""
	AuthToken     AuthTypeEnum = "auth_token"
	CustomAuth    AuthTypeEnum = "custom_auth"
	HMACKey       AuthTypeEnum = "hmac_key"
	BasicAuthUser AuthTypeEnum = "basic_auth_user"
	JWTClaim      AuthTypeEnum = "jwt_claim"
	OIDCUser      AuthTypeEnum = "oidc_user"
	OAuthKey      AuthTypeEnum = "oauth_key"
	UnsetAuth     AuthTypeEnum = ""

	// For routing triggers
	All RoutingTriggerOnType = "all"
	Any RoutingTriggerOnType = "any"

	// Subscription Types
	GQLSubscriptionUndefined   SubscriptionType = ""
	GQLSubscriptionWS          SubscriptionType = "graphql-ws"
	GQLSubscriptionTransportWS SubscriptionType = "graphql-transport-ws"
	GQLSubscriptionSSE         SubscriptionType = "sse"

	// TykInternalApiHeader - flags request as internal api looping request
	TykInternalApiHeader = "x-tyk-internal"

	HeaderLocation       = "header"
	URLParamLocation     = "url-param"
	URLLocation          = "url"
	ExpirationTimeFormat = "2006-01-02 15:04"

	Self                 = "self"
	DefaultAPIVersionKey = "x-api-version"
	HeaderBaseAPIID      = "x-tyk-base-api-id"

	AuthTokenType = "authToken"
	JWTType       = "jwt"
	HMACType      = "hmac"
	BasicType     = "basic"
	CoprocessType = "coprocess"
	OAuthType     = "oauth"
	// ExternalOAuthType holds configuration for an external OAuth provider.
	// Deprecated: ExternalOAuth support was deprecated in Tyk 5.7.0.
	// To avoid any disruptions, we recommend that you use JSON Web Token (JWT) instead,
	// as explained in https://tyk.io/docs/basic-config-and-security/security/authentication-authorization/ext-oauth-middleware/.
	ExternalOAuthType = "externalOAuth"
	// OIDCType holds configuration for OpenID Connect.
	// Deprecated: OIDC support has been deprecated from 5.7.0.
	// To avoid any disruptions, we recommend that you use JSON Web Token (JWT) instead,
	// as explained in https://tyk.io/docs/api-management/client-authentication/#integrate-with-openid-connect-deprecated.

	OIDCType = "oidc"

	// OAuthAuthorizationTypeClientCredentials is the authorization type for client credentials flow.
	OAuthAuthorizationTypeClientCredentials = "clientCredentials"
	// OAuthAuthorizationTypePassword is the authorization type for password flow.
	OAuthAuthorizationTypePassword = "password"
	// OAuthAuthorizationTypeJWTBearer is the authorization type for the OAuth 2.0 JWT Bearer grant (RFC 7523).
	// It is available only for Tyk OAS APIs.
	OAuthAuthorizationTypeJWTBearer = "jwtBearer"

	// OAuth2ClientAuthBasic and OAuth2ClientAuthPost are the client authentication
	// methods defined by RFC 6749 Section 2.3.1 (the `token_endpoint_auth_method`
	// values IdPs publish). Shared by upstream OAuth (ClientAuthData.Method) and
	// the OAS OAuth2 token-exchange feature (oas.OAuth2ClientAuth.Method).
	OAuth2ClientAuthBasic = "client_secret_basic"
	OAuth2ClientAuthPost  = "client_secret_post"

	// JSON-RPC protocol versions
	JsonRPC20 = "2.0"

	// Application protocols
	AppProtocolMCP = "mcp"

	// MCPAggregatorTargetURL is the reserved upstream URL of an MCP aggregator.
	// An aggregator serves its catalogue from aggregated MCP proxies on the same
	// gateway and never proxies to this URL.
	MCPAggregatorTargetURL = "tyk://mcp-aggregator"
)

var (
	// Deprecated: Use ErrClassicAPIExpected instead.
	ErrAPIMigrated                         = errors.New("the supplied API definition is in Tyk classic format, please use OAS format for this API")
	ErrClassicAPIExpected                  = errors.New("this API endpoint only supports Tyk Classic APIs; please use the appropriate Tyk OAS API endpoint")
	ErrAPINotMigrated                      = errors.New("the supplied API definition is in OAS format, please use the Tyk classic format for this API")
	ErrOASGetForOldAPI                     = errors.New("the requested API definition is in Tyk classic format, please use old api endpoint")
	ErrImportWithTykExtension              = errors.New("the import payload should not contain x-tyk-api-gateway")
	ErrPayloadWithoutTykExtension          = errors.New("the payload should contain x-tyk-api-gateway")
	ErrPayloadWithoutTykStreamingExtension = errors.New("the payload should contain x-tyk-streaming")
	ErrAPINotFound                         = errors.New("API not found")
	ErrMissingAPIID                        = errors.New("missing API ID")
)

type EndpointMethodMeta struct {
	Action  EndpointMethodAction `bson:"action" json:"action"`
	Code    int                  `bson:"code" json:"code"`
	Data    string               `bson:"data" json:"data"`
	Headers map[string]string    `bson:"headers" json:"headers"`
}

type MockResponseMeta struct {
	Disabled   bool              `bson:"disabled" json:"disabled"`
	Path       string            `bson:"path" json:"path"`
	Method     string            `bson:"method" json:"method"`
	IgnoreCase bool              `bson:"ignore_case" json:"ignore_case"`
	Code       int               `bson:"code" json:"code"`
	Body       string            `bson:"body" json:"body"`
	Headers    map[string]string `bson:"headers" json:"headers"`
}

type EndPointMeta struct {
	Disabled   bool   `bson:"disabled" json:"disabled"`
	Path       string `bson:"path" json:"path"`
	Method     string `bson:"method" json:"method"`
	IgnoreCase bool   `bson:"ignore_case" json:"ignore_case"`
	// Deprecated. Use Method instead.
	MethodActions map[string]EndpointMethodMeta `bson:"method_actions,omitempty" json:"method_actions,omitempty"`
}

type CacheMeta struct {
	Disabled               bool   `bson:"disabled" json:"disabled"`
	Method                 string `bson:"method" json:"method"`
	Path                   string `bson:"path" json:"path"`
	CacheKeyRegex          string `bson:"cache_key_regex" json:"cache_key_regex"`
	CacheOnlyResponseCodes []int  `bson:"cache_response_codes" json:"cache_response_codes"`
	Timeout                int64  `bson:"timeout" json:"timeout"`
}

type RequestInputType string

type TemplateData struct {
	Input          RequestInputType `bson:"input_type" json:"input_type"`
	Mode           SourceMode       `bson:"template_mode" json:"template_mode"`
	EnableSession  bool             `bson:"enable_session" json:"enable_session"`
	TemplateSource string           `bson:"template_source" json:"template_source"`
}

type TemplateMeta struct {
	Disabled     bool         `bson:"disabled" json:"disabled"`
	TemplateData TemplateData `bson:"template_data" json:"template_data"`
	Path         string       `bson:"path" json:"path"`
	Method       string       `bson:"method" json:"method"`
}

type TransformJQMeta struct {
	Filter string `bson:"filter" json:"filter"`
	Path   string `bson:"path" json:"path"`
	Method string `bson:"method" json:"method"`
}

type HeaderInjectionMeta struct {
	Disabled      bool              `bson:"disabled" json:"disabled"`
	DeleteHeaders []string          `bson:"delete_headers" json:"delete_headers"`
	AddHeaders    map[string]string `bson:"add_headers" json:"add_headers"`
	Path          string            `bson:"path" json:"path"`
	Method        string            `bson:"method" json:"method"`
	ActOnResponse bool              `bson:"act_on" json:"act_on"`
}

func (h *HeaderInjectionMeta) Enabled() bool {
	return !h.Disabled && (len(h.AddHeaders) > 0 || len(h.DeleteHeaders) > 0)
}

type HardTimeoutMeta struct {
	Disabled bool   `bson:"disabled" json:"disabled"`
	Path     string `bson:"path" json:"path"`
	Method   string `bson:"method" json:"method"`
	// Deprecated: Use TimeoutDuration instead.
	TimeOut         int                      `bson:"timeout" json:"timeout"`
	TimeoutDuration tyktime.ReadableDuration `bson:"duration,omitempty" json:"duration,omitempty"`
}

type TrackEndpointMeta struct {
	Disabled bool   `bson:"disabled" json:"disabled"`
	Path     string `bson:"path" json:"path"`
	Method   string `bson:"method" json:"method"`
}

// RateLimitMeta configures rate limits per API path.
type RateLimitMeta struct {
	Disabled bool   `bson:"disabled" json:"disabled"`
	Path     string `bson:"path" json:"path"`
	Method   string `bson:"method" json:"method"`

	Rate float64 `bson:"rate" json:"rate"`
	Per  float64 `bson:"per" json:"per"`
}

// Valid will return true if the rate limit should be applied.
func (r *RateLimitMeta) Valid() bool {
	if err := r.Err(); err != nil {
		return false
	}
	return true
}

// Err checks the rate limit configuration for validity and returns an error if it is not valid.
// It checks for a nil value, the enabled flag and valid values for each setting.
func (r *RateLimitMeta) Err() error {
	if r == nil || r.Disabled {
		return errors.New("rate limit disabled")
	}
	if r.Per <= 0 {
		return fmt.Errorf("rate limit disabled: per invalid")
	}
	if r.Rate == 0 {
		return fmt.Errorf("rate limit disabled: rate zero")
	}
	return nil
}

type InternalMeta struct {
	Disabled bool   `bson:"disabled" json:"disabled"`
	Path     string `bson:"path" json:"path"`
	Method   string `bson:"method" json:"method"`
}

type RequestSizeMeta struct {
	Disabled  bool   `bson:"disabled" json:"disabled"`
	Path      string `bson:"path" json:"path"`
	Method    string `bson:"method" json:"method"`
	SizeLimit int64  `bson:"size_limit" json:"size_limit"`
}

type CircuitBreakerMeta struct {
	Disabled             bool    `bson:"disabled" json:"disabled"`
	Path                 string  `bson:"path" json:"path"`
	Method               string  `bson:"method" json:"method"`
	ThresholdPercent     float64 `bson:"threshold_percent" json:"threshold_percent"`
	Samples              int64   `bson:"samples" json:"samples"`
	ReturnToServiceAfter int     `bson:"return_to_service_after" json:"return_to_service_after"`
	DisableHalfOpenState bool    `bson:"disable_half_open_state" json:"disable_half_open_state"`
}

type StringRegexMap struct {
	MatchPattern string `bson:"match_rx" json:"match_rx"`
	Reverse      bool   `bson:"reverse" json:"reverse"`
	matchRegex   *regexp.Regexp
}

// Empty is a utility function that returns true if the value is empty.
func (r StringRegexMap) Empty() bool {
	return r.MatchPattern == "" && !r.Reverse
}

type RoutingTriggerOptions struct {
	HeaderMatches         map[string]StringRegexMap `bson:"header_matches" json:"header_matches"`
	QueryValMatches       map[string]StringRegexMap `bson:"query_val_matches" json:"query_val_matches"`
	PathPartMatches       map[string]StringRegexMap `bson:"path_part_matches" json:"path_part_matches"`
	SessionMetaMatches    map[string]StringRegexMap `bson:"session_meta_matches" json:"session_meta_matches"`
	RequestContextMatches map[string]StringRegexMap `bson:"request_context_matches" json:"request_context_matches"`
	PayloadMatches        StringRegexMap            `bson:"payload_matches" json:"payload_matches"`
}

// NewRoutingTriggerOptions allocates the maps inside RoutingTriggerOptions.
func NewRoutingTriggerOptions() RoutingTriggerOptions {
	return RoutingTriggerOptions{
		HeaderMatches:         make(map[string]StringRegexMap),
		QueryValMatches:       make(map[string]StringRegexMap),
		PathPartMatches:       make(map[string]StringRegexMap),
		SessionMetaMatches:    make(map[string]StringRegexMap),
		RequestContextMatches: make(map[string]StringRegexMap),
		PayloadMatches:        StringRegexMap{},
	}
}

type RoutingTrigger struct {
	On        RoutingTriggerOnType  `bson:"on" json:"on"`
	Options   RoutingTriggerOptions `bson:"options" json:"options"`
	RewriteTo string                `bson:"rewrite_to" json:"rewrite_to"`
}

type URLRewriteMeta struct {
	Disabled     bool             `bson:"disabled" json:"disabled"`
	Path         string           `bson:"path" json:"path"`
	Method       string           `bson:"method" json:"method"`
	MatchPattern string           `bson:"match_pattern" json:"match_pattern"`
	RewriteTo    string           `bson:"rewrite_to" json:"rewrite_to"`
	Triggers     []RoutingTrigger `bson:"triggers" json:"triggers"`
	MatchRegexp  *regexp.Regexp   `json:"-"`
}

type VirtualMeta struct {
	Disabled             bool       `bson:"disabled" json:"disabled"`
	ResponseFunctionName string     `bson:"response_function_name" json:"response_function_name"`
	FunctionSourceType   SourceMode `bson:"function_source_type" json:"function_source_type"`
	FunctionSourceURI    string     `bson:"function_source_uri" json:"function_source_uri"`
	Path                 string     `bson:"path" json:"path"`
	Method               string     `bson:"method" json:"method"`
	UseSession           bool       `bson:"use_session" json:"use_session"`
	ProxyOnError         bool       `bson:"proxy_on_error" json:"proxy_on_error"`
}

type MethodTransformMeta struct {
	Disabled bool   `bson:"disabled" json:"disabled"`
	Path     string `bson:"path" json:"path"`
	Method   string `bson:"method" json:"method"`
	ToMethod string `bson:"to_method" json:"to_method"`
}

type ValidatePathMeta struct {
	Disabled    bool                    `bson:"disabled" json:"disabled"`
	Path        string                  `bson:"path" json:"path"`
	Method      string                  `bson:"method" json:"method"`
	Schema      map[string]interface{}  `bson:"-" json:"schema"`
	SchemaB64   string                  `bson:"schema_b64" json:"schema_b64,omitempty"`
	SchemaCache gojsonschema.JSONLoader `bson:"-" json:"-"`
	// Allows override of default 422 Unprocessible Entity response code for validation errors.
	ErrorResponseCode int `bson:"error_response_code" json:"error_response_code"`
}

type ValidateRequestMeta struct {
	Enabled bool   `bson:"enabled" json:"enabled"`
	Path    string `bson:"path" json:"path"`
	Method  string `bson:"method" json:"method"`
	// Allows override of default 422 Unprocessible Entity response code for validation errors.
	ErrorResponseCode int `bson:"error_response_code" json:"error_response_code"`
}

type PersistGraphQLMeta struct {
	Path      string                 `bson:"path" json:"path"`
	Method    string                 `bson:"method" json:"method"`
	Operation string                 `bson:"operation" json:"operation"`
	Variables map[string]interface{} `bson:"variables" json:"variables"`
}

type GoPluginMeta struct {
	Disabled   bool   `bson:"disabled" json:"disabled"`
	Path       string `bson:"path" json:"path"`
	Method     string `bson:"method" json:"method"`
	PluginPath string `bson:"plugin_path" json:"plugin_path"`
	SymbolName string `bson:"func_name" json:"func_name"`
}

type ExtendedPathsSet struct {
	Ignored                 []EndPointMeta        `bson:"ignored" json:"ignored,omitempty"`
	WhiteList               []EndPointMeta        `bson:"white_list" json:"white_list,omitempty"`
	BlackList               []EndPointMeta        `bson:"black_list" json:"black_list,omitempty"`
	MockResponse            []MockResponseMeta    `bson:"mock_response" json:"mock_response,omitempty"`
	Cached                  []string              `bson:"cache" json:"cache,omitempty"`
	AdvanceCacheConfig      []CacheMeta           `bson:"advance_cache_config" json:"advance_cache_config,omitempty"`
	Transform               []TemplateMeta        `bson:"transform" json:"transform,omitempty"`
	TransformResponse       []TemplateMeta        `bson:"transform_response" json:"transform_response,omitempty"`
	TransformJQ             []TransformJQMeta     `bson:"transform_jq" json:"transform_jq,omitempty"`
	TransformJQResponse     []TransformJQMeta     `bson:"transform_jq_response" json:"transform_jq_response,omitempty"`
	TransformHeader         []HeaderInjectionMeta `bson:"transform_headers" json:"transform_headers,omitempty"`
	TransformResponseHeader []HeaderInjectionMeta `bson:"transform_response_headers" json:"transform_response_headers,omitempty"`
	HardTimeouts            []HardTimeoutMeta     `bson:"hard_timeouts" json:"hard_timeouts,omitempty"`
	CircuitBreaker          []CircuitBreakerMeta  `bson:"circuit_breakers" json:"circuit_breakers,omitempty"`
	URLRewrite              []URLRewriteMeta      `bson:"url_rewrites" json:"url_rewrites,omitempty"`
	Virtual                 []VirtualMeta         `bson:"virtual" json:"virtual,omitempty"`
	SizeLimit               []RequestSizeMeta     `bson:"size_limits" json:"size_limits,omitempty"`
	MethodTransforms        []MethodTransformMeta `bson:"method_transforms" json:"method_transforms,omitempty"`
	TrackEndpoints          []TrackEndpointMeta   `bson:"track_endpoints" json:"track_endpoints,omitempty"`
	DoNotTrackEndpoints     []TrackEndpointMeta   `bson:"do_not_track_endpoints" json:"do_not_track_endpoints,omitempty"`
	ValidateJSON            []ValidatePathMeta    `bson:"validate_json" json:"validate_json,omitempty"`
	ValidateRequest         []ValidateRequestMeta `bson:"validate_request" json:"validate_request,omitempty"`
	Internal                []InternalMeta        `bson:"internal" json:"internal,omitempty"`
	GoPlugin                []GoPluginMeta        `bson:"go_plugin" json:"go_plugin,omitempty"`
	PersistGraphQL          []PersistGraphQLMeta  `bson:"persist_graphql" json:"persist_graphql"`
	RateLimit               []RateLimitMeta       `bson:"rate_limit" json:"rate_limit"`
}

// Clear omits values that have OAS API definition conversions in place.
func (e *ExtendedPathsSet) Clear() {
	// The values listed within don't have a conversion from OAS in place.
	// When the conversion is added, delete the individual field to clear it.
	*e = ExtendedPathsSet{
		TransformJQ:         e.TransformJQ,
		TransformJQResponse: e.TransformJQResponse,
		PersistGraphQL:      e.PersistGraphQL,
	}
}

// VersionDefinition is a struct that holds the versioning information for an API.
type VersionDefinition struct {
	// Enabled indicates whether this version is enabled or not.
	Enabled bool `bson:"enabled" json:"enabled"`

	// Name is the name of this version.
	Name string `bson:"name" json:"name"`

	// Default is the default version to use if no version is specified in the request.
	Default string `bson:"default" json:"default"`

	// Location is the location in the request where the version information can be found.
	Location string `bson:"location" json:"location"`

	// Key is the key to use to extract the version information from the specified location.
	Key string `bson:"key" json:"key"`

	// StripPath is a deprecated field. Use StripVersioningData instead.
	StripPath bool `bson:"strip_path" json:"strip_path"` // Deprecated. Use StripVersioningData instead.

	// StripVersioningData indicates whether to strip the versioning data from the request.
	StripVersioningData bool `bson:"strip_versioning_data" json:"strip_versioning_data"`

	// UrlVersioningPattern is the regex pattern to match in the URL for versioning.
	UrlVersioningPattern string `bson:"url_versioning_pattern" json:"url_versioning_pattern"`

	// FallbackToDefault indicates whether to fallback to the default version if the version in the request does not exist.
	FallbackToDefault bool `bson:"fallback_to_default" json:"fallback_to_default"`

	// Versions is a map of version names to version ApiIDs.
	Versions map[string]string `bson:"versions" json:"versions"`

	// BaseID is a hidden field used internally that represents the ApiID of the base API.
	BaseID string `bson:"base_id" json:"-"` // json tag is `-` because we want this to be hidden to user
}

func (v *VersionDefinition) ResolvedDefault() string {
	if v.Default == Self {
		return v.Name
	}
	return v.Default
}

type VersionData struct {
	NotVersioned   bool                   `bson:"not_versioned" json:"not_versioned"`
	DefaultVersion string                 `bson:"default_version" json:"default_version"`
	Versions       map[string]VersionInfo `bson:"versions" json:"versions"`
}

type VersionInfo struct {
	Name      string    `bson:"name" json:"name"`
	Expires   string    `bson:"expires" json:"expires"`
	ExpiresTs time.Time `bson:"-" json:"-"`
	Paths     struct {
		Ignored   []string `bson:"ignored" json:"ignored"`
		WhiteList []string `bson:"white_list" json:"white_list"`
		BlackList []string `bson:"black_list" json:"black_list"`
	} `bson:"paths" json:"paths"`
	UseExtendedPaths              bool                     `bson:"use_extended_paths" json:"use_extended_paths"`
	ExtendedPaths                 ExtendedPathsSet         `bson:"extended_paths" json:"extended_paths"`
	GlobalHeaders                 map[string]string        `bson:"global_headers" json:"global_headers"`
	GlobalHeadersRemove           []string                 `bson:"global_headers_remove" json:"global_headers_remove"`
	GlobalHeadersDisabled         bool                     `bson:"global_headers_disabled" json:"global_headers_disabled"`
	GlobalResponseHeaders         map[string]string        `bson:"global_response_headers" json:"global_response_headers"`
	GlobalResponseHeadersRemove   []string                 `bson:"global_response_headers_remove" json:"global_response_headers_remove"`
	GlobalResponseHeadersDisabled bool                     `bson:"global_response_headers_disabled" json:"global_response_headers_disabled"`
	IgnoreEndpointCase            bool                     `bson:"ignore_endpoint_case" json:"ignore_endpoint_case"`
	GlobalSizeLimit               int64                    `bson:"global_size_limit" json:"global_size_limit"`
	GlobalSizeLimitDisabled       bool                     `bson:"global_size_limit_disabled" json:"global_size_limit_disabled"`
	GlobalEnforceTimeout          tyktime.ReadableDuration `bson:"global_enforce_timeout" json:"global_enforce_timeout"`
	GlobalEnforceTimeoutDisabled  bool                     `bson:"global_enforce_timeout_disabled" json:"global_enforce_timeout_disabled"`
	OverrideTarget                string                   `bson:"override_target" json:"override_target"`
}

func (v *VersionInfo) GlobalHeadersEnabled() bool {
	return !v.GlobalHeadersDisabled && (len(v.GlobalHeaders) > 0 || len(v.GlobalHeadersRemove) > 0)
}

func (v *VersionInfo) GlobalResponseHeadersEnabled() bool {
	return !v.GlobalResponseHeadersDisabled && (len(v.GlobalResponseHeaders) > 0 || len(v.GlobalResponseHeadersRemove) > 0)
}

func (v *VersionInfo) HasEndpointReqHeader() bool {
	if !v.UseExtendedPaths {
		return false
	}

	for _, trh := range v.ExtendedPaths.TransformHeader {
		if trh.Enabled() {
			return true
		}
	}

	return false
}

func (v *VersionInfo) HasEndpointResHeader() bool {
	if !v.UseExtendedPaths {
		return false
	}

	for _, trh := range v.ExtendedPaths.TransformResponseHeader {
		if trh.Enabled() {
			return true
		}
	}

	return false
}

// AuthProviderMeta defines the configuration for an authentication provider.
type AuthProviderMeta struct {
	// Name specifies the name of the authentication provider.
	// Possible values are: "oidc", "jwt", "saml", "ldap", "social", "custom".
	Name AuthProviderCode `bson:"name" json:"name"`

	// StorageEngine specifies the storage engine to use for the authentication provider.
	// Possible values are: "redis", "mongo", "hybrid", "ldap", "rpc".
	StorageEngine StorageEngineCode `bson:"storage_engine" json:"storage_engine"`

	// Meta contains the specific configuration for the authentication provider.
	// The structure of this map depends on the value of the `Name` field.
	Meta map[string]interface{} `bson:"meta" json:"meta"`
}

type SessionProviderMeta struct {
	Name          SessionProviderCode    `bson:"name" json:"name"`
	StorageEngine StorageEngineCode      `bson:"storage_engine" json:"storage_engine"`
	Meta          map[string]interface{} `bson:"meta" json:"meta"`
}

type EventHandlerTriggerConfig struct {
	Handler     TykEventHandlerName    `bson:"handler_name" json:"handler_name"`
	HandlerMeta map[string]interface{} `bson:"handler_meta" json:"handler_meta"`
}

type EventHandlerMetaConfig struct {
	Events map[TykEvent][]EventHandlerTriggerConfig `bson:"events" json:"events"`
}

type MiddlewareDefinition struct {
	Disabled       bool   `bson:"disabled" json:"disabled"`
	Name           string `bson:"name" json:"name"`
	Path           string `bson:"path" json:"path"`
	Code           string `bson:"code,omitempty" json:"code,omitempty"`
	RequireSession bool   `bson:"require_session" json:"require_session"`
	RawBodyOnly    bool   `bson:"raw_body_only" json:"raw_body_only"`

	// RuntimeHandlerName is set by the gateway at API-load time when the JS
	// driver rebrands handler globals to per-(file, name) unique aliases.
	// Dispatch reads this when non-empty and falls back to Name otherwise.
	// Transient — never serialized.
	RuntimeHandlerName string `bson:"-" json:"-"`
}

// IDExtractorConfig specifies the configuration for ID extractor
type IDExtractorConfig struct {
	// HeaderName is the header name to extract ID from.
	HeaderName string `mapstructure:"header_name" bson:"header_name" json:"header_name,omitempty"`
	// FormParamName is the form parameter name to extract ID from.
	FormParamName string `mapstructure:"param_name" bson:"param_name" json:"param_name,omitempty"`
	// RegexExpression is the regular expression to match ID.
	RegexExpression string `mapstructure:"regex_expression" bson:"regex_expression" json:"regex_expression,omitempty"`
	// RegexMatchIndex is the index from which ID to be extracted after a match.
	RegexMatchIndex int `mapstructure:"regex_match_index" bson:"regex_match_index" json:"regex_match_index,omitempty"`
	// XPathExp is the xpath expression to match ID.
	XPathExpression string `mapstructure:"xpath_expression" bson:"xpath_expression" json:"xpath_expression,omitempty"`
}

type MiddlewareIdExtractor struct {
	Disabled        bool                   `bson:"disabled" json:"disabled"`
	ExtractFrom     IdExtractorSource      `bson:"extract_from" json:"extract_from"`
	ExtractWith     IdExtractorType        `bson:"extract_with" json:"extract_with"`
	ExtractorConfig map[string]interface{} `bson:"extractor_config" json:"extractor_config"`
	Extractor       IDExtractor            `bson:"-" json:"-"`
}

type MiddlewareSection struct {
	Pre         []MiddlewareDefinition `bson:"pre" json:"pre"`
	Post        []MiddlewareDefinition `bson:"post" json:"post"`
	PostKeyAuth []MiddlewareDefinition `bson:"post_key_auth" json:"post_key_auth"`
	AuthCheck   MiddlewareDefinition   `bson:"auth_check" json:"auth_check"`
	TrafficLogs MiddlewareDefinition   `bson:"traffic_logs" json:"traffic_logs"`
	Response    []MiddlewareDefinition `bson:"response" json:"response"`
	Driver      MiddlewareDriver       `bson:"driver" json:"driver"`
	IdExtractor MiddlewareIdExtractor  `bson:"id_extractor" json:"id_extractor"`
}

type CacheOptions struct {
	CacheTimeout               int64    `bson:"cache_timeout" json:"cache_timeout"`
	EnableCache                bool     `bson:"enable_cache" json:"enable_cache"`
	CacheAllSafeRequests       bool     `bson:"cache_all_safe_requests" json:"cache_all_safe_requests"`
	CacheOnlyResponseCodes     []int    `bson:"cache_response_codes" json:"cache_response_codes"`
	EnableUpstreamCacheControl bool     `bson:"enable_upstream_cache_control" json:"enable_upstream_cache_control"`
	CacheControlTTLHeader      string   `bson:"cache_control_ttl_header" json:"cache_control_ttl_header"`
	CacheByHeaders             []string `bson:"cache_by_headers" json:"cache_by_headers"`
}

type ResponseProcessor struct {
	Name    string      `bson:"name" json:"name"`
	Options interface{} `bson:"options" json:"options"`
}

// DNSDiscoveryConfig is used with gRPC upstreams (`h2c://` only) to resolve the upstream hostname
// and set the load balancing target list to the returned addresses.
// It requires `enable_load_balancing` and cannot be combined with
// `service_discovery`.
type DNSDiscoveryConfig struct {
	// Enabled determines if DNS discovery is active.
	Enabled bool `bson:"enabled" json:"enabled"`

	// RefreshInterval is how often the hostname is resolved. Defaults to 30s, minimum 5s.
	RefreshInterval tyktime.ReadableDuration `bson:"refresh_interval" json:"refresh_interval"`

	// StaleTTL is how long the last known good addresses keep being used if the resolver becomes unreachable. Set as human-readable format; (e.g. `300s`).
	// Empty or `0` means that known addresses will continue to be used until a lookup succeeds. Once expired, requests fail with 503.
	StaleTTL tyktime.ReadableDuration `bson:"stale_ttl" json:"stale_ttl"`

	// ConnectionDraining controls the behaviour when an address is no longer returned by the DNS resolver.
	// Disabled by default.
	ConnectionDraining *ConnectionDrainingConfig `bson:"connection_draining,omitempty" json:"connection_draining,omitempty"`
}

// ConnectionDrainingConfig controls the behaviour when an address is no longer returned by the DNS resolver.
type ConnectionDrainingConfig struct {
	// Enabled maintains connections for the `timeout` period after they are no longer returned by the DNS resolver. Default: false.
	// When disabled, connections close once idle.
	Enabled bool `bson:"enabled" json:"enabled"`

	// Timeout is how long connections to a removed address stay open. Set as human-readable format; default: 30s (when enabled).
	Timeout tyktime.ReadableDuration `bson:"timeout" json:"timeout"`
}

type ServiceDiscoveryConfiguration struct {
	UseDiscoveryService bool   `bson:"use_discovery_service" json:"use_discovery_service"`
	QueryEndpoint       string `bson:"query_endpoint" json:"query_endpoint"`
	UseNestedQuery      bool   `bson:"use_nested_query" json:"use_nested_query"`
	ParentDataPath      string `bson:"parent_data_path" json:"parent_data_path"`
	DataPath            string `bson:"data_path" json:"data_path"`
	PortDataPath        string `bson:"port_data_path" json:"port_data_path"`
	TargetPath          string `bson:"target_path" json:"target_path"`
	UseTargetList       bool   `bson:"use_target_list" json:"use_target_list"`
	CacheDisabled       bool   `bson:"cache_disabled" json:"cache_disabled"`
	CacheTimeout        int64  `bson:"cache_timeout" json:"cache_timeout"`
	EndpointReturnsList bool   `bson:"endpoint_returns_list" json:"endpoint_returns_list"`
}

// CacheOptions returns the timeout value in effect, and a bool if cache is enabled.
func (sd *ServiceDiscoveryConfiguration) CacheOptions() (int64, bool) {
	return sd.CacheTimeout, !sd.CacheDisabled
}

type OIDProviderConfig struct {
	Issuer    string            `bson:"issuer" json:"issuer"`
	ClientIDs map[string]string `bson:"client_ids" json:"client_ids"`
}

// OpenID Connect middleware support will be deprecated starting from 5.7.0.
// To avoid any disruptions, we recommend that you use JSON Web Token (JWT) instead,
// as explained in https://tyk.io/docs/basic-config-and-security/security/authentication-authorization/openid-connect/.
type OpenIDOptions struct {
	Providers         []OIDProviderConfig `bson:"providers" json:"providers"`
	SegregateByClient bool                `bson:"segregate_by_client" json:"segregate_by_client"`
}

type ScopeClaim struct {
	ScopeClaimName string            `bson:"scope_claim_name" json:"scope_claim_name,omitempty"`
	ScopeToPolicy  map[string]string `json:"scope_to_policy,omitempty"`
}

type Scopes struct {
	JWT  ScopeClaim `bson:"jwt" json:"jwt,omitempty"`
	OIDC ScopeClaim `bson:"oidc" json:"oidc,omitempty"`
}

// APIDefinition represents the configuration for a single proxied API and it's versions.
//
// swagger:model
type APIDefinition struct {
	Id                  model.ObjectID `bson:"_id,omitempty" json:"id,omitempty" gorm:"primaryKey;column:_id"`
	Name                string         `bson:"name" json:"name"`
	Expiration          string         `bson:"expiration" json:"expiration,omitempty"`
	ExpirationTs        time.Time      `bson:"-" json:"-"`
	Slug                string         `bson:"slug" json:"slug"`
	ListenPort          int            `bson:"listen_port" json:"listen_port"`
	Protocol            string         `bson:"protocol" json:"protocol"`
	EnableProxyProtocol bool           `bson:"enable_proxy_protocol" json:"enable_proxy_protocol"`
	JsonRpcVersion      string         `bson:"json_rpc_version,omitempty" json:"json_rpc_version,omitempty"`
	ApplicationProtocol string         `bson:"application_protocol,omitempty" json:"application_protocol,omitempty"`
	// MCP must serialize nil as BSON null: Dashboard updates use $set, so
	// omitting it would retain a previously stored Origin configuration.
	MCP              *MCPConfig    `bson:"mcp" json:"mcp,omitempty"`
	APIID            string        `bson:"api_id" json:"api_id"`
	OrgID            string        `bson:"org_id" json:"org_id"`
	UseKeylessAccess bool          `bson:"use_keyless" json:"use_keyless"`
	UseOauth2        bool          `bson:"use_oauth2" json:"use_oauth2"`
	ExternalOAuth    ExternalOAuth `bson:"external_oauth" json:"external_oauth"`
	UseOpenID        bool          `bson:"use_openid" json:"use_openid"`
	OpenIDOptions    OpenIDOptions `bson:"openid_options" json:"openid_options"`
	Oauth2Meta       struct {
		AllowedAccessTypes     []osin.AccessRequestType    `bson:"allowed_access_types" json:"allowed_access_types"`
		AllowedAuthorizeTypes  []osin.AuthorizeRequestType `bson:"allowed_authorize_types" json:"allowed_authorize_types"`
		AuthorizeLoginRedirect string                      `bson:"auth_login_redirect" json:"auth_login_redirect"`
	} `bson:"oauth_meta" json:"oauth_meta"`
	Auth         AuthConfig            `bson:"auth" json:"auth"` // Deprecated: Use AuthConfigs instead.
	AuthConfigs  map[string]AuthConfig `bson:"auth_configs" json:"auth_configs"`
	UseBasicAuth bool                  `bson:"use_basic_auth" json:"use_basic_auth"`
	BasicAuth    struct {
		DisableCaching     bool   `bson:"disable_caching" json:"disable_caching"`
		CacheTTL           int    `bson:"cache_ttl" json:"cache_ttl"`
		ExtractFromBody    bool   `bson:"extract_from_body" json:"extract_from_body"`
		BodyUserRegexp     string `bson:"body_user_regexp" json:"body_user_regexp"`
		BodyPasswordRegexp string `bson:"body_password_regexp" json:"body_password_regexp"`
	} `bson:"basic_auth" json:"basic_auth"`
	UseMutualTLSAuth   bool     `bson:"use_mutual_tls_auth" json:"use_mutual_tls_auth"`
	ClientCertificates []string `bson:"client_certificates" json:"client_certificates"`

	// UpstreamCertificates stores the domain to certificate mapping for upstream mutualTLS
	UpstreamCertificates map[string]string `bson:"upstream_certificates" json:"upstream_certificates"`
	// UpstreamCertificatesDisabled disables upstream mutualTLS on the API
	UpstreamCertificatesDisabled bool `bson:"upstream_certificates_disabled" json:"upstream_certificates_disabled,omitempty"`

	// PinnedPublicKeys stores the public key pinning details
	PinnedPublicKeys map[string]string `bson:"pinned_public_keys" json:"pinned_public_keys"`
	// CertificatePinningDisabled disables public key pinning
	CertificatePinningDisabled bool `bson:"certificate_pinning_disabled" json:"certificate_pinning_disabled,omitempty"`

	EnableJWT                  bool                 `bson:"enable_jwt" json:"enable_jwt"`
	UseStandardAuth            bool                 `bson:"use_standard_auth" json:"use_standard_auth"`
	UseGoPluginAuth            bool                 `bson:"use_go_plugin_auth" json:"use_go_plugin_auth"`       // Deprecated. Use CustomPluginAuthEnabled instead.
	EnableCoProcessAuth        bool                 `bson:"enable_coprocess_auth" json:"enable_coprocess_auth"` // Deprecated. Use CustomPluginAuthEnabled instead.
	CustomPluginAuthEnabled    bool                 `bson:"custom_plugin_auth_enabled" json:"custom_plugin_auth_enabled"`
	JWTSigningMethod           string               `bson:"jwt_signing_method" json:"jwt_signing_method"`
	JWTSource                  string               `bson:"jwt_source" json:"jwt_source"`
	JWTJwksURIs                []JWK                `bson:"jwt_jwks_uris" json:"jwt_jwks_uris"`
	JWTIdentityBaseField       string               `bson:"jwt_identit_base_field" json:"jwt_identity_base_field"`
	JWTClientIDBaseField       string               `bson:"jwt_client_base_field" json:"jwt_client_base_field"`
	JWTPolicyFieldName         string               `bson:"jwt_policy_field_name" json:"jwt_policy_field_name"`
	JWTDefaultPolicies         []string             `bson:"jwt_default_policies" json:"jwt_default_policies"`
	JWTIssuedAtValidationSkew  uint64               `bson:"jwt_issued_at_validation_skew" json:"jwt_issued_at_validation_skew"`
	JWTExpiresAtValidationSkew uint64               `bson:"jwt_expires_at_validation_skew" json:"jwt_expires_at_validation_skew"`
	JWTNotBeforeValidationSkew uint64               `bson:"jwt_not_before_validation_skew" json:"jwt_not_before_validation_skew"`
	JWTSkipKid                 bool                 `bson:"jwt_skip_kid" json:"jwt_skip_kid"`
	Scopes                     Scopes               `bson:"scopes" json:"scopes,omitempty"`
	IDPClientIDMappingDisabled bool                 `bson:"idp_client_id_mapping_disabled" json:"idp_client_id_mapping_disabled"`
	JWTScopeToPolicyMapping    map[string]string    `bson:"jwt_scope_to_policy_mapping" json:"jwt_scope_to_policy_mapping"` // Deprecated: use Scopes.JWT.ScopeToPolicy or Scopes.OIDC.ScopeToPolicy
	JWTScopeClaimName          string               `bson:"jwt_scope_claim_name" json:"jwt_scope_claim_name"`               // Deprecated: use Scopes.JWT.ScopeClaimName or Scopes.OIDC.ScopeClaimName
	NotificationsDetails       NotificationsManager `bson:"notifications" json:"notifications"`
	EnableSignatureChecking    bool                 `bson:"enable_signature_checking" json:"enable_signature_checking"`
	HmacAllowedClockSkew       float64              `bson:"hmac_allowed_clock_skew" json:"hmac_allowed_clock_skew"`
	HmacAllowedAlgorithms      []string             `bson:"hmac_allowed_algorithms" json:"hmac_allowed_algorithms"`
	RequestSigning             RequestSigningMeta   `bson:"request_signing" json:"request_signing"`
	BaseIdentityProvidedBy     AuthTypeEnum         `bson:"base_identity_provided_by" json:"base_identity_provided_by"`
	VersionDefinition          VersionDefinition    `bson:"definition" json:"definition"`
	VersionData                VersionData          `bson:"version_data" json:"version_data"` // Deprecated. Use VersionDefinition instead.
	UptimeTests                UptimeTests          `bson:"uptime_tests" json:"uptime_tests"`
	Proxy                      ProxyConfig          `bson:"proxy" json:"proxy"`
	DisableRateLimit           bool                 `bson:"disable_rate_limit" json:"disable_rate_limit"`
	DisableQuota               bool                 `bson:"disable_quota" json:"disable_quota"`
	CustomMiddleware           MiddlewareSection    `bson:"custom_middleware" json:"custom_middleware"`
	// CustomMiddlewareBundle is the bundle filename (or comma-separated list of
	// bundle filenames) resolved against the gateway's bundle_base_url. A single
	// name takes the legacy single-bundle load path unchanged. Two or more
	// comma-separated names enable multi-bundle composition: each bundle is
	// fetched into its own subdirectory under the API's bundle root, and the
	// manifests are merged into the effective custom_middleware section in
	// declaration order — array hooks (pre/post/post_key_auth/response)
	// concatenate; auth_check may be set by at most one bundle.
	CustomMiddlewareBundle               string                 `bson:"custom_middleware_bundle" json:"custom_middleware_bundle"`
	CustomMiddlewareBundleDisabled       bool                   `bson:"custom_middleware_bundle_disabled" json:"custom_middleware_bundle_disabled"`
	CacheOptions                         CacheOptions           `bson:"cache_options" json:"cache_options"`
	SessionLifetimeRespectsKeyExpiration bool                   `bson:"session_lifetime_respects_key_expiration" json:"session_lifetime_respects_key_expiration,omitempty"`
	SessionLifetime                      int64                  `bson:"session_lifetime" json:"session_lifetime"`
	Active                               bool                   `bson:"active" json:"active"`
	Internal                             bool                   `bson:"internal" json:"internal"`
	AuthProvider                         AuthProviderMeta       `bson:"auth_provider" json:"auth_provider"`
	SessionProvider                      SessionProviderMeta    `bson:"session_provider" json:"session_provider"`
	EventHandlers                        EventHandlerMetaConfig `bson:"event_handlers" json:"event_handlers"`
	EnableBatchRequestSupport            bool                   `bson:"enable_batch_request_support" json:"enable_batch_request_support"`
	EnableIpWhiteListing                 bool                   `mapstructure:"enable_ip_whitelisting" bson:"enable_ip_whitelisting" json:"enable_ip_whitelisting"`
	AllowedIPs                           []string               `mapstructure:"allowed_ips" bson:"allowed_ips" json:"allowed_ips"`
	EnableIpBlacklisting                 bool                   `mapstructure:"enable_ip_blacklisting" bson:"enable_ip_blacklisting" json:"enable_ip_blacklisting"`
	BlacklistedIPs                       []string               `mapstructure:"blacklisted_ips" bson:"blacklisted_ips" json:"blacklisted_ips"`
	IPAccessControlDisabled              bool                   `mapstructure:"ip_access_control_disabled" bson:"ip_access_control_disabled" json:"ip_access_control_disabled"`
	DontSetQuotasOnCreate                bool                   `mapstructure:"dont_set_quota_on_create" bson:"dont_set_quota_on_create" json:"dont_set_quota_on_create"`
	ExpireAnalyticsAfter                 int64                  `mapstructure:"expire_analytics_after" bson:"expire_analytics_after" json:"expire_analytics_after"` // must have an expireAt TTL index set (http://docs.mongodb.org/manual/tutorial/expire-data/)
	ResponseProcessors                   []ResponseProcessor    `bson:"response_processors" json:"response_processors"`
	CORS                                 CORSConfig             `bson:"CORS" json:"CORS"`
	Domain                               string                 `bson:"domain" json:"domain"`
	DomainDisabled                       bool                   `bson:"domain_disabled" json:"domain_disabled,omitempty"`
	Certificates                         []string               `bson:"certificates" json:"certificates"`
	DoNotTrack                           bool                   `bson:"do_not_track" json:"do_not_track"`
	EnableContextVars                    bool                   `bson:"enable_context_vars" json:"enable_context_vars"`
	ConfigData                           map[string]interface{} `bson:"config_data" json:"config_data"`
	ConfigDataDisabled                   bool                   `bson:"config_data_disabled" json:"config_data_disabled"`
	TagHeaders                           []string               `bson:"tag_headers" json:"tag_headers"`
	GlobalRateLimit                      GlobalRateLimit        `bson:"global_rate_limit" json:"global_rate_limit"`
	StripAuthData                        bool                   `bson:"strip_auth_data" json:"strip_auth_data"`
	EnableDetailedRecording              bool                   `bson:"enable_detailed_recording" json:"enable_detailed_recording"`
	GraphQL                              GraphQLConfig          `bson:"graphql" json:"graphql"`
	AnalyticsPlugin                      AnalyticsPluginConfig  `bson:"analytics_plugin" json:"analytics_plugin,omitempty"`

	// Gateway segment tags
	TagsDisabled bool     `bson:"tags_disabled" json:"tags_disabled,omitempty"`
	Tags         []string `bson:"tags" json:"tags"`

	// IsOAS is set to true when API has an OAS definition (created in OAS or migrated to OAS)
	IsOAS       bool   `bson:"is_oas" json:"is_oas,omitempty"`
	VersionName string `bson:"-" json:"-"`

	DetailedTracing bool `bson:"detailed_tracing" json:"detailed_tracing"`

	// UpstreamAuth stores information about authenticating against upstream.
	UpstreamAuth UpstreamAuth `bson:"upstream_auth" json:"upstream_auth"`

	// SecurityRequirements stores all OAS security requirements (auto-populated from OpenAPI description import)
	// When len(SecurityRequirements) > 1, OR logic is automatically applied.
	//
	// Storage tag intentionally omits bson:",omitempty" — a nil here is
	// the signal that the operator removed all security from the API
	// and must overwrite any stored value, not be silently dropped from
	// a $set update.
	SecurityRequirements [][]string `json:"security_requirements,omitempty" bson:"security_requirements"`

	// SecurityRequirementScopes preserves the per-scheme scope arrays from
	// OAS root `security:` Security Requirement Objects. Aligned by index
	// with SecurityRequirements: entry i carries the scope map for the
	// schemes named in SecurityRequirements[i]. Scopes are honoured only
	// for schemes whose OAS type is oauth2 or openIdConnect — other
	// schemes always round-trip with an empty scope array (OAS 3.0
	// §4.8.30.1).
	//
	// Storage tag intentionally omits bson:",omitempty" — see
	// SecurityRequirements above. A nil after an operator edit must
	// reach storage as null so the prior value is cleared.
	SecurityRequirementScopes []map[string][]string `json:"security_requirement_scopes,omitempty" bson:"security_requirement_scopes"`

	// ErrorOverrides contains the configurations for error response customization.
	ErrorOverrides         ErrorOverridesMap `bson:"error_overrides" json:"error_overrides"`
	ErrorOverridesDisabled bool              `bson:"error_overrides_disabled" json:"error_overrides_disabled" `
}

// MCPConfig contains request-security settings shared by Classic and OAS MCP
// APIs.
type MCPConfig struct {
	// TrustedOrigins contains concrete HTTP(S) origins allowed to send MCP
	// requests in addition to the API's own externally visible origin.
	TrustedOrigins []string `bson:"trusted_origins,omitempty" json:"trusted_origins,omitempty"`

	// OAuthBroker enables the Gateway-owned OAuth authorization-server identity
	// for an MCP mirror API. It is opt-in so existing direct/static OAuth flows
	// retain their current contract.
	OAuthBroker *MCPOAuthBrokerConfig `bson:"oauth_broker,omitempty" json:"oauth_broker,omitempty"`
}

// MCPOAuthBrokerConfig fixes the public and upstream resource identities used
// by the MCP OAuth broker. PublicOrigin is an origin without a path;
// PublicResource must equal PublicOrigin plus the API listen path.
type MCPOAuthBrokerConfig struct {
	Enabled                bool     `bson:"enabled" json:"enabled"`
	PublicOrigin           string   `bson:"public_origin,omitempty" json:"public_origin,omitempty"`
	PublicResource         string   `bson:"public_resource,omitempty" json:"public_resource,omitempty"`
	UpstreamResource       string   `bson:"upstream_resource,omitempty" json:"upstream_resource,omitempty"`
	TrustedEndpointOrigins []string `bson:"trusted_endpoint_origins,omitempty" json:"trusted_endpoint_origins,omitempty"`
	AllowInsecureLoopback  bool     `bson:"allow_insecure_loopback,omitempty" json:"allow_insecure_loopback,omitempty"`
}

// Validate validates MCP request-security configuration.
func (m *MCPConfig) Validate() error {
	if m == nil {
		return nil
	}
	if _, err := internalhttputil.CanonicalOrigins(m.TrustedOrigins); err != nil {
		return err
	}
	if m.OAuthBroker == nil || !m.OAuthBroker.Enabled {
		return nil
	}
	return m.OAuthBroker.Validate("")
}

type JWK struct {
	// URL is the jwk endpoint
	URL string `json:"url"`
	// CacheTimeout defines how long the JWKS will be kept in the cache before forcing a refresh from the JWKS endpoint.
	CacheTimeout tyktime.ReadableDuration `bson:"cache_timeout" json:"cache_timeout"`
}

// GetCacheTimeoutSeconds returns the cache timeout in seconds, using the default expiration if CacheTimeout is zero or negative.
func (jwk *JWK) GetCacheTimeoutSeconds(defaultExpiration int64) int64 {
	if jwk.CacheTimeout > 0 {
		return int64(jwk.CacheTimeout.Seconds())
	}
	return defaultExpiration
}

// UpstreamAuth holds the configurations related to upstream API authentication.
type UpstreamAuth struct {
	// Enabled enables upstream API authentication.
	Enabled bool `bson:"enabled" json:"enabled"`
	// BasicAuth holds the basic authentication configuration for upstream API authentication.
	BasicAuth UpstreamBasicAuth `bson:"basic_auth" json:"basic_auth"`
	// OAuth holds the OAuth2 configuration for the upstream client credentials API authentication.
	OAuth UpstreamOAuth `bson:"oauth" json:"oauth"`
}

// IsEnabled checks if UpstreamAuthentication is enabled for the API.
func (u *UpstreamAuth) IsEnabled() bool {
	return u.Enabled && (u.BasicAuth.Enabled || u.OAuth.Enabled)
}

// IsEnabled checks if UpstreamOAuth is enabled for the API.
func (u UpstreamOAuth) IsEnabled() bool {
	return u.Enabled
}

// UpstreamBasicAuth holds upstream basic authentication configuration.
type UpstreamBasicAuth struct {
	// Enabled enables upstream basic authentication.
	Enabled bool `bson:"enabled" json:"enabled,omitempty"`
	// Username is the username to be used for upstream basic authentication.
	Username string `bson:"username" json:"username"`
	// Password is the password to be used for upstream basic authentication.
	Password string `bson:"password" json:"password"`
	// Header holds the configuration for custom header name to be used for upstream basic authentication.
	// Defaults to `Authorization`.
	Header AuthSource `bson:"header" json:"header"`
}

// UpstreamOAuth holds upstream OAuth2 authentication configuration.
type UpstreamOAuth struct {
	// Enabled enables upstream OAuth2 authentication.
	Enabled bool `bson:"enabled" json:"enabled"`
	// AllowedAuthorizeTypes specifies the allowed authorization types for upstream OAuth2 authentication.
	AllowedAuthorizeTypes []string `bson:"allowed_authorize_types" json:"allowed_authorize_types"`
	// ClientCredentials holds the client credentials for upstream OAuth2 authentication.
	ClientCredentials ClientCredentials `bson:"client_credentials" json:"client_credentials"`
	// PasswordAuthentication holds the configuration for upstream OAauth password authentication flow.
	PasswordAuthentication PasswordAuthentication `bson:"password,omitempty" json:"password,omitempty"`
	// JWTBearer holds the configuration for the upstream OAuth2 JWT Bearer grant (RFC 7523).
	// Supported only for Tyk OAS APIs.
	JWTBearer UpstreamOAuthJWTBearer `bson:"jwt_bearer,omitempty" json:"jwt_bearer,omitempty"`
}

// UpstreamOAuthJWTBearer holds the configuration for the upstream OAuth2 JWT Bearer grant (RFC 7523).
// Tyk mints a JWT signed (RS256) with the private key of the certificate CertID, and exchanges it
// at TokenURL for an access token that is then sent to the upstream.
type UpstreamOAuthJWTBearer struct {
	// Header holds the configuration for the custom header to be used for OAuth authentication.
	Header AuthSource `bson:"header" json:"header"`
	// TokenURL is the token endpoint of the authorization server.
	TokenURL string `bson:"token_url" json:"token_url"`
	// CertID is the ID of the certificate in the Tyk certificate store whose RSA private key signs the JWT.
	CertID string `bson:"cert_id" json:"cert_id"`
	// Issuer is the `iss` claim of the JWT.
	Issuer string `bson:"issuer" json:"issuer"`
	// Subject is the `sub` claim of the JWT.
	Subject string `bson:"subject" json:"subject"`
	// Audience is the `aud` claim of the JWT.
	Audience string `bson:"audience" json:"audience"`
	// ExpiresIn is the lifetime of the signed JWT (`exp` = now + ExpiresIn).
	// When zero/unset, the gateway uses a 2 minute default.
	ExpiresIn tyktime.ReadableDuration `bson:"expires_in,omitempty" json:"expires_in,omitempty"`
}

// PasswordAuthentication holds the configuration for upstream OAuth2 password authentication flow.
type PasswordAuthentication struct {
	ClientAuthData
	// Header holds the configuration for the custom header to be used for OAuth authentication.
	Header AuthSource `bson:"header" json:"header"`
	// Username is the username to be used for upstream OAuth2 password authentication.
	Username string `bson:"username" json:"username"`
	// Password is the password to be used for upstream OAuth2 password authentication.
	Password string `bson:"password" json:"password"`
	// TokenURL is the resource server's token endpoint
	// URL. This is a constant specific to each server.
	TokenURL string `bson:"token_url" json:"token_url"`
	// Scopes specifies optional requested permissions.
	Scopes []string `bson:"scopes" json:"scopes,omitempty"`
	// ExtraMetadata holds the keys that we want to extract from the token and pass to the upstream.
	ExtraMetadata []string `bson:"extra_metadata" json:"extra_metadata,omitempty"`

	// TokenProvider is the OAuth2 password authentication flow token for internal use.
	Token *oauth2.Token `bson:"-" json:"-"`
}

// ClientAuthData holds the client ID and secret for upstream OAuth2 authentication.
type ClientAuthData struct {
	// ClientID is the application's ID.
	ClientID string `bson:"client_id" json:"client_id"`
	// ClientSecret is the application's secret.
	ClientSecret string `bson:"client_secret,omitempty" json:"client_secret,omitempty"` // client secret is optional for password flow
	// Method controls how the client credentials are sent to the upstream token
	// endpoint (RFC 6749 Section 2.3.1). Valid values are `client_secret_basic`
	// (credentials in the Authorization header only, no fallback) and
	// `client_secret_post` (credentials in the request body only, no fallback).
	// When empty, Tyk keeps the historical auto-detect behaviour: it tries the
	// header first and falls back to the body on failure. Unlike the OAuth2
	// token-exchange clientAuth.method, empty deliberately does NOT default to
	// client_secret_basic — existing APIs pointed at body-only IdPs rely on the
	// fallback.
	Method string `bson:"method,omitempty" json:"method,omitempty"`
}

// ClientCredentials holds the client credentials for upstream OAuth2 authentication.
type ClientCredentials struct {
	ClientAuthData
	// Header holds the configuration for the custom header to be used for OAuth authentication.
	Header AuthSource `bson:"header" json:"header"`
	// TokenURL is the resource server's token endpoint
	// URL. This is a constant specific to each server.
	TokenURL string `bson:"token_url" json:"token_url"`
	// Scopes specifies optional requested permissions.
	Scopes []string `bson:"scopes" json:"scopes,omitempty"`
	// ExtraMetadata holds the keys that we want to extract from the token and pass to the upstream.
	ExtraMetadata []string `bson:"extra_metadata" json:"extra_metadata,omitempty"`

	// TokenProvider is the OAuth2 token provider for internal use.
	TokenProvider oauth2.TokenSource `bson:"-" json:"-"`
}

// AuthSource is a common type to be used for auth configurations.
type AuthSource struct {
	// Enabled enables the auth source.
	Enabled bool `bson:"enabled" json:"enabled"`
	// Name specifies the key to be used in the auth source.
	Name string `bson:"name" json:"name"`
}

// IsEnabled returns the enabled status of the auth source.
func (a AuthSource) IsEnabled() bool {
	return a.Enabled
}

// AuthKeyName returns the key name to be used for the auth source.
func (a AuthSource) AuthKeyName() string {
	if !a.IsEnabled() {
		return ""
	}

	return a.Name
}

// AnalyticsPluginConfig holds the configuration for the analytics custom function plugins
type AnalyticsPluginConfig struct {
	// Enabled activates the custom plugin
	Enabled bool `bson:"enable" json:"enable,omitempty"`
	// PluginPath is the path to the shared object file or path to js code.
	PluginPath string `bson:"plugin_path" json:"plugin_path,omitempty"`
	// FunctionName is the name of the method.
	FuncName string `bson:"func_name" json:"func_name,omitempty"`
}

// UptimeTests holds the test configuration for uptime tests.
type UptimeTests struct {
	// Disabled indicates whether the uptime test configuration is disabled.
	Disabled bool `bson:"disabled" json:"disabled"`
	// CheckList represents a collection of HostCheckObject used to define multiple checks in uptime test configurations.
	CheckList []HostCheckObject `bson:"check_list" json:"check_list"`
	// Config defines the configuration settings for uptime tests, including analytics expiration and service discovery.
	Config UptimeTestsConfig `bson:"config" json:"config"`
}

// UptimeTestCommand handles additional checks for tcp connections.
type CheckCommand struct {
	Name    string `bson:"name" json:"name"`
	Message string `bson:"message" json:"message"`
}

// HostCheckObject represents a single uptime test check.
type HostCheckObject struct {
	CheckURL            string            `bson:"url" json:"url"`
	Protocol            string            `bson:"protocol" json:"protocol"`
	Timeout             time.Duration     `bson:"timeout" json:"timeout"`
	EnableProxyProtocol bool              `bson:"enable_proxy_protocol" json:"enable_proxy_protocol"`
	Commands            []CheckCommand    `bson:"commands" json:"commands"`
	Method              string            `bson:"method" json:"method"`
	Headers             map[string]string `bson:"headers" json:"headers"`
	Body                string            `bson:"body" json:"body"`
}

// AddCommand will append a new command to the test.
func (h *HostCheckObject) AddCommand(name, message string) {
	command := CheckCommand{
		Name:    name,
		Message: message,
	}

	h.Commands = append(h.Commands, command)
}

type UptimeTestsConfig struct {
	ExpireUptimeAnalyticsAfter int64                         `bson:"expire_utime_after" json:"expire_utime_after"` // must have an expireAt TTL index set (http://docs.mongodb.org/manual/tutorial/expire-data/)
	ServiceDiscovery           ServiceDiscoveryConfiguration `bson:"service_discovery" json:"service_discovery"`
	RecheckWait                int                           `bson:"recheck_wait" json:"recheck_wait"`
}

type AuthConfig struct {
	Name              string          `mapstructure:"name" bson:"name" json:"name"`
	UseParam          bool            `mapstructure:"use_param" bson:"use_param" json:"use_param"`
	ParamName         string          `mapstructure:"param_name" bson:"param_name" json:"param_name"`
	UseCookie         bool            `mapstructure:"use_cookie" bson:"use_cookie" json:"use_cookie"`
	CookieName        string          `mapstructure:"cookie_name" bson:"cookie_name" json:"cookie_name"`
	DisableHeader     bool            `mapstructure:"disable_header" bson:"disable_header" json:"disable_header"`
	AuthHeaderName    string          `mapstructure:"auth_header_name" bson:"auth_header_name" json:"auth_header_name"`
	UseCertificate    bool            `mapstructure:"use_certificate" bson:"use_certificate" json:"use_certificate"`
	ValidateSignature bool            `mapstructure:"validate_signature" bson:"validate_signature" json:"validate_signature"`
	Signature         SignatureConfig `mapstructure:"signature" bson:"signature" json:"signature,omitempty"`
}

type SignatureConfig struct {
	Algorithm        string `mapstructure:"algorithm" bson:"algorithm" json:"algorithm"`
	Header           string `mapstructure:"header" bson:"header" json:"header"`
	UseParam         bool   `mapstructure:"use_param" bson:"use_param" json:"use_param"`
	ParamName        string `mapstructure:"param_name" bson:"param_name" json:"param_name"`
	Secret           string `mapstructure:"secret" bson:"secret" json:"secret"`
	AllowedClockSkew int64  `mapstructure:"allowed_clock_skew" bson:"allowed_clock_skew" json:"allowed_clock_skew"`
	ErrorCode        int    `mapstructure:"error_code" bson:"error_code" json:"error_code"`
	ErrorMessage     string `mapstructure:"error_message" bson:"error_message" json:"error_message"`
}

type GlobalRateLimit struct {
	Disabled bool    `bson:"disabled" json:"disabled"`
	Rate     float64 `bson:"rate" json:"rate"`
	Per      float64 `bson:"per" json:"per"`
}

type BundleManifest struct {
	FileList         []string          `bson:"file_list" json:"file_list"`
	CustomMiddleware MiddlewareSection `bson:"custom_middleware" json:"custom_middleware"`
	Checksum         string            `bson:"checksum" json:"checksum"`
	Signature        string            `bson:"signature" json:"signature"`
}

type RequestSigningMeta struct {
	IsEnabled       bool     `bson:"is_enabled" json:"is_enabled"`
	Secret          string   `bson:"secret" json:"secret"`
	KeyId           string   `bson:"key_id" json:"key_id"`
	Algorithm       string   `bson:"algorithm" json:"algorithm"`
	HeaderList      []string `bson:"header_list" json:"header_list"`
	CertificateId   string   `bson:"certificate_id" json:"certificate_id"`
	SignatureHeader string   `bson:"signature_header" json:"signature_header"`
}

type ProxyConfig struct {
	PreserveHostHeader          bool                          `bson:"preserve_host_header" json:"preserve_host_header"`
	ListenPath                  string                        `bson:"listen_path" json:"listen_path"`
	TargetURL                   string                        `bson:"target_url" json:"target_url"`
	DisableStripSlash           bool                          `bson:"disable_strip_slash" json:"disable_strip_slash"`
	StripListenPath             bool                          `bson:"strip_listen_path" json:"strip_listen_path"`
	EnableLoadBalancing         bool                          `bson:"enable_load_balancing" json:"enable_load_balancing"`
	Targets                     []string                      `bson:"target_list" json:"target_list"`
	StructuredTargetList        *HostList                     `bson:"-" json:"-"`
	CheckHostAgainstUptimeTests bool                          `bson:"check_host_against_uptime_tests" json:"check_host_against_uptime_tests"`
	ServiceDiscovery            ServiceDiscoveryConfiguration `bson:"service_discovery" json:"service_discovery"`
	// DNSDiscovery contains the configuration related to DNS discovery.
	DNSDiscovery DNSDiscoveryConfig `bson:"dns_discovery" json:"dns_discovery"`
	Transport    struct {
		SSLInsecureSkipVerify   bool     `bson:"ssl_insecure_skip_verify" json:"ssl_insecure_skip_verify"`
		SSLCipherSuites         []string `bson:"ssl_ciphers" json:"ssl_ciphers"`
		SSLMinVersion           uint16   `bson:"ssl_min_version" json:"ssl_min_version"`
		SSLMaxVersion           uint16   `bson:"ssl_max_version" json:"ssl_max_version"`
		SSLForceCommonNameCheck bool     `json:"ssl_force_common_name_check"`
		ProxyURL                string   `bson:"proxy_url" json:"proxy_url"`
	} `bson:"transport" json:"transport"`
}

type CORSConfig struct {
	Enable             bool     `bson:"enable" json:"enable"`
	AllowedOrigins     []string `bson:"allowed_origins" json:"allowed_origins"`
	AllowedMethods     []string `bson:"allowed_methods" json:"allowed_methods"`
	AllowedHeaders     []string `bson:"allowed_headers" json:"allowed_headers"`
	ExposedHeaders     []string `bson:"exposed_headers" json:"exposed_headers"`
	AllowCredentials   bool     `bson:"allow_credentials" json:"allow_credentials"`
	MaxAge             int      `bson:"max_age" json:"max_age"`
	OptionsPassthrough bool     `bson:"options_passthrough" json:"options_passthrough"`
	Debug              bool     `bson:"debug" json:"debug"`
}

// GraphQLConfig is the root config object for a GraphQL API.
type GraphQLConfig struct {
	// Enabled indicates if GraphQL should be enabled.
	Enabled bool `bson:"enabled" json:"enabled"`
	// ExecutionMode is the mode to define how an api behaves.
	ExecutionMode GraphQLExecutionMode `bson:"execution_mode" json:"execution_mode"`
	// Version defines the version of the GraphQL config and engine to be used.
	Version GraphQLConfigVersion `bson:"version" json:"version"`
	// Schema is the GraphQL Schema exposed by the GraphQL API/Upstream/Engine.
	Schema string `bson:"schema" json:"schema"`
	// LastSchemaUpdate contains the date and time of the last triggered schema update to the upstream.
	LastSchemaUpdate *time.Time `bson:"last_schema_update" json:"last_schema_update,omitempty"`
	// TypeFieldConfigurations is a rule set of data source and mapping of a schema field.
	TypeFieldConfigurations []datasource.TypeFieldConfiguration `bson:"type_field_configurations" json:"type_field_configurations"`
	// GraphQLPlayground is the Playground specific configuration.
	GraphQLPlayground GraphQLPlayground `bson:"playground" json:"playground"`
	// Engine holds the configuration for engine v2 and upwards.
	Engine GraphQLEngineConfig `bson:"engine" json:"engine"`
	// Proxy holds the configuration for a proxy only api.
	Proxy GraphQLProxyConfig `bson:"proxy" json:"proxy"`
	// Subgraph holds the configuration for a GraphQL federation subgraph.
	Subgraph GraphQLSubgraphConfig `bson:"subgraph" json:"subgraph"`
	// Supergraph holds the configuration for a GraphQL federation supergraph.
	Supergraph GraphQLSupergraphConfig `bson:"supergraph" json:"supergraph"`
	// Introspection holds the configuration for GraphQL Introspection
	Introspection GraphQLIntrospectionConfig `bson:"introspection" json:"introspection"`
}

type GraphQLConfigVersion string

const (
	GraphQLConfigVersionNone     GraphQLConfigVersion = ""
	GraphQLConfigVersion1        GraphQLConfigVersion = "1"
	GraphQLConfigVersion2        GraphQLConfigVersion = "2"
	GraphQLConfigVersion3Preview GraphQLConfigVersion = "3-preview"
)

type GraphQLIntrospectionConfig struct {
	Disabled bool `bson:"disabled" json:"disabled"`
}

type GraphQLResponseExtensions struct {
	OnErrorForwarding bool `bson:"on_error_forwarding" json:"on_error_forwarding"`
}

type GraphQLProxyConfig struct {
	Features              GraphQLProxyFeaturesConfig             `bson:"features" json:"features"`
	AuthHeaders           map[string]string                      `bson:"auth_headers" json:"auth_headers"`
	SubscriptionType      SubscriptionType                       `bson:"subscription_type" json:"subscription_type,omitempty"`
	SSEUsePost            bool                                   `bson:"sse_use_post" json:"sse_use_post"`
	RequestHeaders        map[string]string                      `bson:"request_headers" json:"request_headers"`
	UseResponseExtensions GraphQLResponseExtensions              `bson:"use_response_extensions" json:"use_response_extensions"`
	RequestHeadersRewrite map[string]RequestHeadersRewriteConfig `json:"request_headers_rewrite" bson:"request_headers_rewrite"`
}

type GraphQLProxyFeaturesConfig struct {
	UseImmutableHeaders bool `bson:"use_immutable_headers" json:"use_immutable_headers"`
}

type RequestHeadersRewriteConfig struct {
	Value  string `json:"value" bson:"value"`
	Remove bool   `json:"remove" bson:"remove"`
}

type GraphQLSubgraphConfig struct {
	SDL string `bson:"sdl" json:"sdl"`
}

type GraphQLSupergraphConfig struct {
	// UpdatedAt contains the date and time of the last update of a supergraph API.
	UpdatedAt            *time.Time              `bson:"updated_at" json:"updated_at,omitempty"`
	Subgraphs            []GraphQLSubgraphEntity `bson:"subgraphs" json:"subgraphs"`
	MergedSDL            string                  `bson:"merged_sdl" json:"merged_sdl"`
	GlobalHeaders        map[string]string       `bson:"global_headers" json:"global_headers"`
	DisableQueryBatching bool                    `bson:"disable_query_batching" json:"disable_query_batching"`
}

type GraphQLSubgraphEntity struct {
	APIID            string            `bson:"api_id" json:"api_id"`
	Name             string            `bson:"name" json:"name"`
	URL              string            `bson:"url" json:"url"`
	SDL              string            `bson:"sdl" json:"sdl"`
	Headers          map[string]string `bson:"headers" json:"headers"`
	SubscriptionType SubscriptionType  `bson:"subscription_type" json:"subscription_type,omitempty"`
	SSEUsePost       bool              `bson:"sse_use_post" json:"sse_use_post"`
}

type GraphQLEngineConfig struct {
	FieldConfigs  []GraphQLFieldConfig      `bson:"field_configs" json:"field_configs"`
	DataSources   []GraphQLEngineDataSource `bson:"data_sources" json:"data_sources"`
	GlobalHeaders []UDGGlobalHeader         `bson:"global_headers" json:"global_headers"`
}

type UDGGlobalHeader struct {
	Key   string `bson:"key" json:"key"`
	Value string `bson:"value" json:"value"`
}

type GraphQLFieldConfig struct {
	TypeName              string   `bson:"type_name" json:"type_name"`
	FieldName             string   `bson:"field_name" json:"field_name"`
	DisableDefaultMapping bool     `bson:"disable_default_mapping" json:"disable_default_mapping"`
	Path                  []string `bson:"path" json:"path"`
}

type GraphQLEngineDataSourceKind string

const (
	GraphQLEngineDataSourceKindREST    = "REST"
	GraphQLEngineDataSourceKindGraphQL = "GraphQL"
	GraphQLEngineDataSourceKindKafka   = "Kafka"
)

type GraphQLEngineDataSource struct {
	Kind       GraphQLEngineDataSourceKind `bson:"kind" json:"kind"`
	Name       string                      `bson:"name" json:"name"`
	Internal   bool                        `bson:"internal" json:"internal"`
	RootFields []GraphQLTypeFields         `bson:"root_fields" json:"root_fields"`
	Config     json.RawMessage             `bson:"config" json:"config"`
}

type GraphQLTypeFields struct {
	Type   string   `bson:"type" json:"type"`
	Fields []string `bson:"fields" json:"fields"`
}

type GraphQLEngineDataSourceConfigREST struct {
	URL     string            `bson:"url" json:"url"`
	Method  string            `bson:"method" json:"method"`
	Headers map[string]string `bson:"headers" json:"headers"`
	Query   []QueryVariable   `bson:"query" json:"query"`
	Body    string            `bson:"body" json:"body"`
}

type GraphQLEngineDataSourceConfigGraphQL struct {
	URL              string            `bson:"url" json:"url"`
	Method           string            `bson:"method" json:"method"`
	Headers          map[string]string `bson:"headers" json:"headers"`
	SubscriptionType SubscriptionType  `bson:"subscription_type" json:"subscription_type,omitempty"`
	SSEUsePost       bool              `bson:"sse_use_post" json:"sse_use_post"`
	HasOperation     bool              `bson:"has_operation" json:"has_operation"`
	Operation        string            `bson:"operation" json:"operation"`
	Variables        json.RawMessage   `bson:"variables" json:"variables"`
}

type GraphQLEngineDataSourceConfigKafka struct {
	BrokerAddresses      []string               `bson:"broker_addresses" json:"broker_addresses"`
	Topics               []string               `bson:"topics" json:"topics"`
	GroupID              string                 `bson:"group_id" json:"group_id"`
	ClientID             string                 `bson:"client_id" json:"client_id"`
	KafkaVersion         string                 `bson:"kafka_version" json:"kafka_version"`
	StartConsumingLatest bool                   `json:"start_consuming_latest"`
	BalanceStrategy      string                 `json:"balance_strategy"`
	IsolationLevel       string                 `json:"isolation_level"`
	SASL                 GraphQLEngineKafkaSASL `json:"sasl"`
}

type GraphQLEngineKafkaSASL struct {
	Enable   bool   `json:"enable"`
	User     string `json:"user"`
	Password string `json:"password"`
}

type QueryVariable struct {
	Name  string `bson:"name" json:"name"`
	Value string `bson:"value" json:"value"`
}

// GraphQLExecutionMode is the mode in which the GraphQL Middleware should operate.
type GraphQLExecutionMode string

const (
	// GraphQLExecutionModeProxyOnly is the mode in which the GraphQL Middleware doesn't evaluate the GraphQL request
	// In other terms, the GraphQL Middleware will not act as a GraphQL server in itself.
	// The GraphQL Middleware will (optionally) validate the request and leave the execution up to the upstream.
	GraphQLExecutionModeProxyOnly GraphQLExecutionMode = "proxyOnly"
	// GraphQLExecutionModeExecutionEngine is the mode in which the GraphQL Middleware will evaluate every request.
	// This means the Middleware will act as a independent GraphQL service which might delegate partial execution to upstreams.
	GraphQLExecutionModeExecutionEngine GraphQLExecutionMode = "executionEngine"
	// GraphQLExecutionModeSubgraph is the mode if the API is defined as a subgraph for usage in GraphQL federation.
	// It will basically act the same as an API in proxyOnly mode but can be used in a supergraph.
	GraphQLExecutionModeSubgraph GraphQLExecutionMode = "subgraph"
	// GraphQLExecutionModeSupergraph is the mode where an API is able to use subgraphs to build a supergraph in GraphQL federation.
	GraphQLExecutionModeSupergraph GraphQLExecutionMode = "supergraph"
)

// GraphQLPlayground represents the configuration for the public playground which will be hosted alongside the api.
type GraphQLPlayground struct {
	// Enabled indicates if the playground should be enabled.
	Enabled bool `bson:"enabled" json:"enabled"`
	// Path sets the path on which the playground will be hosted if enabled.
	Path string `bson:"path" json:"path"`
}

// EncodeForDB will encode map[string]struct variables for saving in URL format
func (a *APIDefinition) EncodeForDB() {
	newVersion := make(map[string]VersionInfo)
	for k, v := range a.VersionData.Versions {
		newK := base64.StdEncoding.EncodeToString([]byte(k))
		v.Name = newK
		newVersion[newK] = v
	}
	a.VersionData.Versions = newVersion

	newUpstreamCerts := make(map[string]string)
	for domain, cert := range a.UpstreamCertificates {
		newD := base64.StdEncoding.EncodeToString([]byte(domain))
		newUpstreamCerts[newD] = cert
	}
	a.UpstreamCertificates = newUpstreamCerts

	newPinnedPublicKeys := make(map[string]string)
	for domain, cert := range a.PinnedPublicKeys {
		newD := base64.StdEncoding.EncodeToString([]byte(domain))
		newPinnedPublicKeys[newD] = cert
	}
	a.PinnedPublicKeys = newPinnedPublicKeys

	for i, version := range a.VersionData.Versions {
		for j, oldSchema := range version.ExtendedPaths.ValidateJSON {

			jsBytes, _ := json.Marshal(oldSchema.Schema)
			oldSchema.SchemaB64 = base64.StdEncoding.EncodeToString(jsBytes)

			a.VersionData.Versions[i].ExtendedPaths.ValidateJSON[j] = oldSchema
		}
	}

	// Auth is deprecated so this code tries to maintain backward compatibility
	if a.Auth.AuthHeaderName == "" {
		a.Auth = a.AuthConfigs["authToken"]
	}
}

func (a *APIDefinition) DecodeFromDB() {
	newVersion := make(map[string]VersionInfo)
	for k, v := range a.VersionData.Versions {
		newK, err := base64.StdEncoding.DecodeString(k)
		if err != nil {
			log.Error("Couldn't Decode, leaving as it may be legacy...")
			newVersion[k] = v
		} else {
			v.Name = string(newK)
			newVersion[string(newK)] = v
		}
	}
	a.VersionData.Versions = newVersion

	newUpstreamCerts := make(map[string]string)
	for domain, cert := range a.UpstreamCertificates {
		newD, err := base64.StdEncoding.DecodeString(domain)
		if err != nil {
			log.Error("Couldn't Decode, leaving as it may be legacy...")
			newUpstreamCerts[domain] = cert
		} else {
			newUpstreamCerts[string(newD)] = cert
		}
	}
	a.UpstreamCertificates = newUpstreamCerts

	newPinnedPublicKeys := make(map[string]string)
	for domain, cert := range a.PinnedPublicKeys {
		newD, err := base64.StdEncoding.DecodeString(domain)
		if err != nil {
			log.Error("Couldn't Decode, leaving as it may be legacy...")
			newPinnedPublicKeys[domain] = cert
		} else {
			newPinnedPublicKeys[string(newD)] = cert
		}
	}
	a.PinnedPublicKeys = newPinnedPublicKeys

	for i, version := range a.VersionData.Versions {
		for j, oldSchema := range version.ExtendedPaths.ValidateJSON {
			jsBytes, _ := base64.StdEncoding.DecodeString(oldSchema.SchemaB64)

			json.Unmarshal(jsBytes, &oldSchema.Schema)
			oldSchema.SchemaB64 = ""

			a.VersionData.Versions[i].ExtendedPaths.ValidateJSON[j] = oldSchema
		}
	}

	// Auth is deprecated so this code tries to maintain backward compatibility
	makeCompatible := func(authType string, enabled bool) {
		if a.AuthConfigs == nil {
			a.AuthConfigs = make(map[string]AuthConfig)
		}

		_, ok := a.AuthConfigs[authType]

		if !ok && enabled {
			a.AuthConfigs[authType] = a.Auth
		}
	}

	makeCompatible("authToken", a.UseStandardAuth)
	makeCompatible("jwt", a.EnableJWT)
}

// Expired returns true if this Version has expired
// and false if it has not expired (or does not have any expiry)
func (v *VersionInfo) Expired() bool {
	// Never expires
	if v.Expires == "" || v.Expires == "-1" {
		return false
	}

	// otherwise use parsed timestamp
	if v.ExpiresTs.IsZero() {
		log.Error("Could not parse expiry date, disallow")
		return true
	}

	return time.Since(v.ExpiresTs) >= 0
}

// ExpiryTime returns the time that this version is due to expire
func (v *VersionInfo) ExpiryTime() (exp time.Time) {
	if v.Expired() {
		return exp
	}
	exp = v.ExpiresTs
	return
}

func (s *StringRegexMap) Check(value string) (match string) {
	if s.matchRegex == nil {
		return
	}

	return s.matchRegex.FindString(value)
}

func (s *StringRegexMap) FindStringSubmatch(value string) (matched bool, match []string) {
	if s.matchRegex == nil {
		return
	}

	match = s.matchRegex.FindStringSubmatch(value)
	if !s.Reverse {
		matched = len(match) > 0
	} else {
		matched = len(match) == 0
	}

	return
}

func (s *StringRegexMap) FindAllStringSubmatch(value string, n int) (matched bool, matches [][]string) {
	matches = s.matchRegex.FindAllStringSubmatch(value, n)
	if !s.Reverse {
		matched = len(matches) > 0
	} else {
		matched = len(matches) == 0
	}

	return
}

func (s *StringRegexMap) Init() error {
	var err error
	if s.matchRegex, err = regexp.Compile(s.MatchPattern); err != nil {
		log.WithError(err).WithField("MatchPattern", s.MatchPattern).
			Error("Could not compile matchRegex for StringRegexMap")
		return err
	}

	return nil
}

func (a *APIDefinition) GenerateAPIID() {
	a.APIID = uuid.NewHex()
}

func (a *APIDefinition) GetAPIDomain() string {
	if a.DomainDisabled {
		return ""
	}
	return a.Domain
}

// listenPathTemplatePrefixes are KV/secret reference schemes (resolved elsewhere in the load
// pipeline) that ValidListenPath must leave untouched rather than mangling with a leading slash.
var listenPathTemplatePrefixes = []string{"env://", "secrets://", "consul://", "vault://", "file://"}

// ValidListenPath returns Proxy.ListenPath normalized with a leading slash and cleaned of any
// "." / ".." segments. Trailing slash is preserved, as it's significant for strict-route
// matching. Empty values and KV/secret template references are returned unchanged.
func (a *APIDefinition) ValidListenPath() string {
	listenPath := a.Proxy.ListenPath

	if listenPath == "" {
		return listenPath
	}

	for _, prefix := range listenPathTemplatePrefixes {
		if strings.HasPrefix(listenPath, prefix) {
			return listenPath
		}
	}

	if !strings.HasPrefix(listenPath, "/") {
		listenPath = "/" + listenPath
	}

	cleaned := path.Clean(listenPath)
	if strings.HasSuffix(listenPath, "/") && cleaned != "/" {
		cleaned += "/"
	}

	return cleaned
}

// SetProtocol configures the transport and application protocol for the API.
func (a *APIDefinition) SetProtocol(transport, application string) {
	a.JsonRpcVersion = transport
	a.ApplicationProtocol = application
}

// IsMCP returns true if this API uses the Model Context Protocol.
func (a *APIDefinition) IsMCP() bool {
	return a.ApplicationProtocol == AppProtocolMCP
}

// MarkAsMCP configures the API definition as a Model Context Protocol (MCP) API.
func (a *APIDefinition) MarkAsMCP() {
	a.SetProtocol(JsonRPC20, AppProtocolMCP)
}

// IsPairedMCPAdapterProxy returns true if this API is a REST-as-MCP proxy
// whose upstream loops into a REST-as-MCP adapter target for a REST API.
func (a *APIDefinition) IsPairedMCPAdapterProxy() bool {
	if a == nil {
		return false
	}

	host, path, ok := mcpadapter.ParseTarget(a.Proxy.TargetURL)
	if !ok {
		return false
	}
	if mcpadapter.IsAPIID(host) {
		return path == "" || path == "/"
	}
	return mcpadapter.IsLoopPath(path)
}

// IsMCPAggregator returns true if this MCP API uses the reserved MCP aggregator
// upstream. A non-MCP API with that target is an ordinary loop to an API named
// "mcp-aggregator". The gateway's APISpec additionally requires the
// x-tyk-mcp-aggregator extension.
func (a *APIDefinition) IsMCPAggregator() bool {
	if a == nil {
		return false
	}
	return a.IsMCP() && strings.TrimSpace(a.Proxy.TargetURL) == MCPAggregatorTargetURL
}

// IsMCPManaged reports whether this API belongs to the MCP management surface.
func (a *APIDefinition) IsMCPManaged() bool {
	if a == nil {
		return false
	}
	return a.IsMCP() || a.IsPairedMCPAdapterProxy()
}

// IsChildAPI returns true if this API is a child API in a versioning hierarchy.
// A child API is identified by having a BaseID that differs from its own APIID.
func (a *APIDefinition) IsChildAPI() bool {
	return a.VersionDefinition.BaseID != "" && a.VersionDefinition.BaseID != a.APIID
}

// IsBaseAPI returns true if this API is a base API with child versions.
// A base API is identified by having versions defined and either no BaseID or BaseID equal to its own APIID.
func (a *APIDefinition) IsBaseAPI() bool {
	return len(a.VersionDefinition.Versions) > 0 &&
		(a.VersionDefinition.BaseID == "" || a.VersionDefinition.BaseID == a.APIID)
}

// IsBaseAPIWithVersioning returns true if this API is a base API with versioning explicitly enabled.
// This is similar to IsBaseAPI but additionally requires versioning to be enabled and have a version name.
func (a *APIDefinition) IsBaseAPIWithVersioning() bool {
	return a.VersionDefinition.Enabled &&
		(a.VersionDefinition.BaseID == "" || a.VersionDefinition.BaseID == a.APIID) &&
		a.VersionDefinition.Name != ""
}

func DummyAPI() APIDefinition {
	endpointMeta := EndPointMeta{
		Path: "abc",
		MethodActions: map[string]EndpointMethodMeta{
			"GET": {
				Action:  Reply,
				Code:    200,
				Data:    "testdata",
				Headers: map[string]string{"header": "value"},
			},
		},
	}
	templateMeta := TemplateMeta{
		TemplateData: TemplateData{Input: RequestJSON, Mode: UseBlob},
	}
	transformJQMeta := TransformJQMeta{
		Filter: "filter",
		Path:   "path",
		Method: "method",
	}
	headerInjectionMeta := HeaderInjectionMeta{
		DeleteHeaders: []string{"header1", "header2"},
		AddHeaders:    map[string]string{},
		Path:          "path",
		Method:        "method",
	}
	hardTimeoutMeta := HardTimeoutMeta{Path: "path", Method: "method", TimeOut: 0}
	circuitBreakerMeta := CircuitBreakerMeta{
		Path:                 "path",
		Method:               "method",
		ThresholdPercent:     0.0,
		Samples:              0,
		ReturnToServiceAfter: 0,
	}
	// TODO: Extend triggers
	urlRewriteMeta := URLRewriteMeta{
		Path:         "",
		Method:       "method",
		MatchPattern: "matchpattern",
		RewriteTo:    "rewriteto",
		Triggers:     []RoutingTrigger{},
	}
	virtualMeta := VirtualMeta{
		ResponseFunctionName: "responsefunctioname",
		FunctionSourceType:   "functionsourcetype",
		FunctionSourceURI:    "functionsourceuri",
		Path:                 "path",
		Method:               "method",
	}
	sizeLimit := RequestSizeMeta{
		Path:      "path",
		Method:    "method",
		SizeLimit: 0,
	}
	methodTransformMeta := MethodTransformMeta{Path: "path", Method: "method", ToMethod: "tomethod"}
	trackEndpointMeta := TrackEndpointMeta{Path: "path", Method: "method"}
	internalMeta := InternalMeta{Path: "path", Method: "method"}
	validatePathMeta := ValidatePathMeta{Path: "path", Method: "method", Schema: map[string]interface{}{}, SchemaB64: ""}
	paths := struct {
		Ignored   []string `bson:"ignored" json:"ignored"`
		WhiteList []string `bson:"white_list" json:"white_list"`
		BlackList []string `bson:"black_list" json:"black_list"`
	}{
		Ignored:   []string{},
		WhiteList: []string{},
		BlackList: []string{},
	}
	versionInfo := VersionInfo{
		Name:             "Default",
		UseExtendedPaths: true,
		Paths:            paths,
		ExtendedPaths: ExtendedPathsSet{
			Ignored:                 []EndPointMeta{endpointMeta},
			WhiteList:               []EndPointMeta{endpointMeta},
			BlackList:               []EndPointMeta{endpointMeta},
			Cached:                  []string{},
			Transform:               []TemplateMeta{templateMeta},
			TransformResponse:       []TemplateMeta{templateMeta},
			TransformJQ:             []TransformJQMeta{transformJQMeta},
			TransformJQResponse:     []TransformJQMeta{transformJQMeta},
			TransformHeader:         []HeaderInjectionMeta{headerInjectionMeta},
			TransformResponseHeader: []HeaderInjectionMeta{headerInjectionMeta},
			HardTimeouts:            []HardTimeoutMeta{hardTimeoutMeta},
			CircuitBreaker:          []CircuitBreakerMeta{circuitBreakerMeta},
			URLRewrite:              []URLRewriteMeta{urlRewriteMeta},
			Virtual:                 []VirtualMeta{virtualMeta},
			SizeLimit:               []RequestSizeMeta{sizeLimit},
			MethodTransforms:        []MethodTransformMeta{methodTransformMeta},
			TrackEndpoints:          []TrackEndpointMeta{trackEndpointMeta},
			DoNotTrackEndpoints:     []TrackEndpointMeta{trackEndpointMeta},
			Internal:                []InternalMeta{internalMeta},
			ValidateJSON:            []ValidatePathMeta{validatePathMeta},
		},
	}
	versionData := struct {
		NotVersioned   bool                   `bson:"not_versioned" json:"not_versioned"`
		DefaultVersion string                 `bson:"default_version" json:"default_version"`
		Versions       map[string]VersionInfo `bson:"versions" json:"versions"`
	}{
		NotVersioned:   true,
		DefaultVersion: "",
		Versions: map[string]VersionInfo{
			"Default": versionInfo,
		},
	}

	defaultCORSConfig := CORSConfig{
		Enable:         false,
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{http.MethodGet, http.MethodPost, http.MethodHead},
		AllowedHeaders: []string{"Origin", "Accept", "Content-Type", "X-Requested-With", "Authorization"},
	}

	graphql := GraphQLConfig{
		Enabled:          false,
		ExecutionMode:    GraphQLExecutionModeProxyOnly,
		Version:          GraphQLConfigVersion2,
		LastSchemaUpdate: nil,
		Proxy: GraphQLProxyConfig{
			Features: GraphQLProxyFeaturesConfig{
				UseImmutableHeaders: true,
			},
			AuthHeaders: map[string]string{},
		},
	}

	errorOverrides := ErrorOverridesMap{
		"400": []ErrorOverride{
			{
				Match: &ErrorMatcher{
					Flag:           "RLT",
					MessagePattern: ".*",
					BodyField:      "error",
					BodyValue:      "invalid",
				},
				Response: ErrorResponse{
					StatusCode: 400,
					Body:       "Bad Request",
					Message:    "Error",
					Template:   "error",
					Headers:    map[string]string{"X-Error": "true"},
				},
			},
		},
	}

	return APIDefinition{
		VersionData:          versionData,
		ConfigData:           map[string]interface{}{},
		AllowedIPs:           []string{},
		PinnedPublicKeys:     map[string]string{},
		ResponseProcessors:   []ResponseProcessor{},
		ClientCertificates:   []string{},
		BlacklistedIPs:       []string{},
		TagHeaders:           []string{},
		UpstreamCertificates: map[string]string{},
		Scopes: Scopes{
			JWT: ScopeClaim{
				ScopeToPolicy: map[string]string{},
			},
			OIDC: ScopeClaim{
				ScopeToPolicy: map[string]string{},
			},
		},
		HmacAllowedAlgorithms: []string{},
		CustomMiddleware: MiddlewareSection{
			Post:        []MiddlewareDefinition{},
			Pre:         []MiddlewareDefinition{},
			PostKeyAuth: []MiddlewareDefinition{},
			AuthCheck:   MiddlewareDefinition{},
			TrafficLogs: MiddlewareDefinition{},
			IdExtractor: MiddlewareIdExtractor{
				ExtractorConfig: map[string]interface{}{},
			},
		},
		Proxy: ProxyConfig{
			DisableStripSlash: true,
		},
		CORS:           defaultCORSConfig,
		Tags:           []string{},
		GraphQL:        graphql,
		ErrorOverrides: errorOverrides,
	}
}

func (a *APIDefinition) GetScopeClaimName() string {
	if reflect.IsEmpty(a.Scopes) {
		return a.JWTScopeClaimName
	}

	if a.UseOpenID {
		return a.Scopes.OIDC.ScopeClaimName
	}

	return a.Scopes.JWT.ScopeClaimName
}

func (a *APIDefinition) GetScopeToPolicyMapping() map[string]string {
	if reflect.IsEmpty(a.Scopes) {
		return a.JWTScopeToPolicyMapping
	}

	if a.UseOpenID {
		return a.Scopes.OIDC.ScopeToPolicy
	}

	return a.Scopes.JWT.ScopeToPolicy
}

var Template = template.New("").Funcs(map[string]interface{}{
	"jsonMarshal": func(v interface{}) (string, error) {
		bs, err := json.Marshal(v)
		return string(bs), err
	},
	"xmlMarshal": func(v interface{}) (string, error) {
		var err error
		var xmlValue []byte
		mv, ok := v.(mxj.Map)
		if ok {
			mxj.XMLEscapeChars(true)
			xmlValue, err = mv.Xml()
		} else {
			res, ok := v.(map[string]interface{})
			if ok {
				mxj.XMLEscapeChars(true)
				xmlValue, err = mxj.Map(res).Xml()
			} else {
				xmlValue, err = xml.MarshalIndent(v, "", "  ")
			}
		}

		return string(xmlValue), err
	},
})

// ExternalOAuth support will be deprecated starting from 5.7.0.
// To avoid any disruptions, we recommend that you use JSON Web Token (JWT) instead,
// as explained in https://tyk.io/docs/basic-config-and-security/security/authentication-authorization/ext-oauth-middleware/.
type ExternalOAuth struct {
	Enabled   bool       `bson:"enabled" json:"enabled"`
	Providers []Provider `bson:"providers" json:"providers"`
}

type Provider struct {
	JWT           JWTValidation `bson:"jwt" json:"jwt"`
	Introspection Introspection `bson:"introspection" json:"introspection"`
}

type JWTValidation struct {
	Enabled                 bool   `bson:"enabled" json:"enabled"`
	SigningMethod           string `bson:"signing_method" json:"signing_method"`
	Source                  string `bson:"source" json:"source"`
	IssuedAtValidationSkew  uint64 `bson:"issued_at_validation_skew" json:"issued_at_validation_skew"`
	NotBeforeValidationSkew uint64 `bson:"not_before_validation_skew" json:"not_before_validation_skew"`
	ExpiresAtValidationSkew uint64 `bson:"expires_at_validation_skew" json:"expires_at_validation_skew"`
	IdentityBaseField       string `bson:"identity_base_field" json:"identity_base_field"`
}

type Introspection struct {
	Enabled           bool               `bson:"enabled" json:"enabled"`
	URL               string             `bson:"url" json:"url"`
	ClientID          string             `bson:"client_id" json:"client_id"`
	ClientSecret      string             `bson:"client_secret" json:"client_secret"`
	IdentityBaseField string             `bson:"identity_base_field" json:"identity_base_field"`
	Cache             IntrospectionCache `bson:"cache" json:"cache"`
}

type IntrospectionCache struct {
	Enabled bool  `bson:"enabled" json:"enabled"`
	Timeout int64 `bson:"timeout" json:"timeout"`
}

// WebHookHandlerConf holds configuration related to webhook event handler.
type WebHookHandlerConf struct {
	// Disabled enables/disables this webhook.
	Disabled bool `bson:"disabled" json:"disabled"`
	// ID optional ID of the webhook, to be used in pro mode.
	ID string `bson:"id" json:"id"`
	// Name is the name of webhook.
	Name string `bson:"name" json:"name"`
	// The method to use for the webhook.
	Method string `bson:"method" json:"method"`
	// The target path on which to send the request.
	TargetPath string `bson:"target_path" json:"target_path"`
	// The template to load in order to format the request.
	TemplatePath string `bson:"template_path" json:"template_path"`
	// Headers to set when firing the webhook.
	HeaderList map[string]string `bson:"header_map" json:"header_map"`
	// The cool-down for the event so it does not trigger again (in seconds).
	EventTimeout int64 `bson:"event_timeout" json:"event_timeout"`
}

// Scan scans WebHookHandlerConf from `any` in.
func (w *WebHookHandlerConf) Scan(in any) error {
	conf, err := reflect.Cast[WebHookHandlerConf](in)
	if err != nil {
		return err
	}

	*w = *conf
	return nil
}

// JSVMEventHandlerConf represents the configuration for a JavaScript VM event handler in the API definition.
type JSVMEventHandlerConf struct {
	// Disabled indicates whether the event handler is inactive.
	Disabled bool `bson:"disabled" json:"disabled"`
	// ID is the optional unique identifier for the event handler.
	ID string `bson:"id" json:"id"`
	// MethodName specifies the JavaScript function name to be executed.
	MethodName string `bson:"name" json:"name"`
	// Path refers to the file path of the JavaScript source code for the handler.
	Path string `bson:"path" json:"path"`
}

// Scan populates the JSVMEventHandlerConf struct by casting and copying data from the provided input.
func (j *JSVMEventHandlerConf) Scan(in any) error {
	conf, err := reflect.Cast[JSVMEventHandlerConf](in)
	if err != nil {
		return err
	}

	*j = *conf
	return nil
}

// LogEventHandlerConf represents the configuration for a log event handler.
type LogEventHandlerConf struct {
	// Disabled indicates whether the handler is inactive.
	Disabled bool `bson:"disabled" json:"disabled"`
	// Prefix specifies the prefix used for log events.
	Prefix string `bson:"prefix" json:"prefix"`
}

// Scan extracts data from the input into the LogEventHandlerConf struct by performing type conversion.
func (l *LogEventHandlerConf) Scan(in any) error {
	conf, err := reflect.Cast[LogEventHandlerConf](in)
	if err != nil {
		return err
	}
	*l = *conf
	return nil
}
