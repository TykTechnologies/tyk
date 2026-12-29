package oas

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/TykTechnologies/tyk/apidef"
	tyktime "github.com/TykTechnologies/tyk/internal/time"
)

// OAuth2 is the container for the OAS-native OAuth 2.0 security scheme.
// It holds the master Enabled toggle, the AuthSources inheritance from
// the standard Tyk security-scheme contract, and optional sub-blocks
// (currently ScopeCheck) that enable specific OAuth-flow features.
//
// Stored under
// x-tyk-api-gateway.server.authentication.securitySchemes[name].
type OAuth2 struct {
	// Enabled is the master switch for this scheme. When false, the
	// entire oauth2 block is inert.
	Enabled bool `bson:"enabled" json:"enabled"`

	// AuthSources configures where the bearer token is read from
	// (Authorization header by default; cookie / query alternatives).
	AuthSources `bson:",inline" json:",inline"`

	// ScopeCheck enables OAS-native scope enforcement. See
	// OAuth2ScopeCheck for the full configuration contract.
	ScopeCheck *OAuth2ScopeCheck `bson:"scopeCheck,omitempty" json:"scopeCheck,omitempty"`

	// ProtectedResourceMetadata configures the RFC 9728 PRM document.
	// New home for PRM; wins over the deprecated top-level
	// authentication.protectedResourceMetadata when both are set.
	ProtectedResourceMetadata *OAuth2PRM `bson:"protectedResourceMetadata,omitempty" json:"protectedResourceMetadata,omitempty"`

	// TokenExchange enables RFC 8693 token exchange. Inbound user
	// tokens are exchanged at the matched provider's IdP for a
	// backend-audienced token before being forwarded upstream. See
	// OAuth2TokenExchange for the full configuration contract.
	TokenExchange *OAuth2TokenExchange `bson:"tokenExchange,omitempty" json:"tokenExchange,omitempty"`
}

// OAuth2PRM configures the RFC 9728 Protected Resource Metadata
// document served for a new-style oauth2 security scheme — the static
// counterpart to the deprecated top-level
// authentication.protectedResourceMetadata block (mirror mode stays on
// the old block). See OAuth2PRMScopesSupported for how the served
// scopes_supported list is assembled.
type OAuth2PRM struct {
	// Enabled activates publishing of the PRM document.
	Enabled bool `bson:"enabled" json:"enabled"`

	// WellKnownPath is the path under the API listen path at which the
	// document is served. Defaults to DefaultPRMWellKnownPath when empty.
	WellKnownPath string `bson:"wellKnownPath,omitempty" json:"wellKnownPath,omitempty"`

	// Resource is the canonical resource identifier this gateway
	// protects. Surfaced as the `resource` field of the PRM document.
	// May contain Tyk context variables, resolved at request time.
	Resource string `bson:"resource,omitempty" json:"resource,omitempty"`

	// AuthorizationServers is the list of issuer URLs published in the
	// PRM document. Clients use these to discover where to obtain a
	// token. At least one entry is required for MCP-proxy APIs.
	AuthorizationServers []string `bson:"authorizationServers,omitempty" json:"authorizationServers,omitempty"`

	// AutoDeriveScopes unions the served scopes_supported with scopes from
	// every `security:` array when nil or true (default); false advertises
	// only the `flows.<flow>.scopes` catalog. See OAuth2PRMScopesSupported.
	AutoDeriveScopes *bool `bson:"autoDeriveScopes,omitempty" json:"autoDeriveScopes,omitempty"`
}

// GetWellKnownPath returns WellKnownPath, or DefaultPRMWellKnownPath
// when unset.
func (prm *OAuth2PRM) GetWellKnownPath() string {
	if prm == nil || prm.WellKnownPath == "" {
		return DefaultPRMWellKnownPath
	}
	return prm.WellKnownPath
}

// IsAutoDeriveScopes reports whether scope auto-derivation is active.
// Nil (the zero value) means enabled; only an explicit false opts out.
func (prm *OAuth2PRM) IsAutoDeriveScopes() bool {
	if prm == nil || prm.AutoDeriveScopes == nil {
		return true
	}
	return *prm.AutoDeriveScopes
}

// IsMirrorMode reports whether this PRM resolves to mirror mode for the
// given API context. Mirror is the implicit default for MCP APIs whose
// PRM configures no static fields (Resource or AuthorizationServers);
// everything else is static. Mirrors ProtectedResourceMetadata.IsMirrorMode
// so the new per-scheme block behaves identically to the deprecated
// top-level block it supersedes.
func (prm *OAuth2PRM) IsMirrorMode(isMCP bool) bool {
	if prm == nil || !prm.Enabled {
		return false
	}
	if prm.Resource != "" || len(prm.AuthorizationServers) > 0 {
		return false
	}
	return isMCP
}

// OAuth2ScopeCheck holds OAS-native scope enforcement configuration.
//
// The required scopes themselves live in the OAS root `security:`
// array (standard OpenAPI). Each entry in `security:` that lists this
// scheme contributes one alternative; the scopes within an entry are
// AND-required; multiple entries are OR. This sub-block carries only
// the token-side knobs (where to read scopes from the JWT, which
// alternatives to read) — it does not redeclare the scope policy.
//
// Tyk supports three enforcement modes via ScopeSource:
//
//   - "union" (default): per-operation `security:` ∪ root `security:`.
//     With per-operation declarations empty, this collapses to the
//     root-only model. With both set, every request must satisfy at
//     least one alternative drawn from the combined set.
//   - "operation": only the matched OAS operation's `security:` array
//     drives the required-scope set; root `security:` is ignored.
//   - "global": only the OAS root `security:` array applies, uniformly
//     to every request on this API.
type OAuth2ScopeCheck struct {
	// Enabled toggles scope enforcement for this scheme. When false the
	// scope-check sub-block is inert and the oauth2 scheme is treated as
	// authentication-only.
	Enabled bool `bson:"enabled" json:"enabled"`

	// ClaimNames is the ordered list of JWT claim names to read scopes
	// from. The gateway reads the value of every listed claim that is
	// present on the token, parses each value into individual scopes
	// (per Separator / JSON-array / comma-separated rules), and
	// **merges** the results into one normalized scope set. The
	// alternatives drawn from OAS `security:` are checked against the
	// merged set — a scope is considered present if it appears in any
	// listed claim.
	//
	// When ClaimNames is empty the gateway uses the default
	// `["scope", "scp"]` so OAuth and OIDC tokens are both honored
	// without operator config. There is no singular ClaimName field —
	// callers always express the source as a list, even when it has
	// one entry.
	ClaimNames []string `bson:"claimNames,omitempty" json:"claimNames,omitempty"`

	// Separator splits the claim's string value into individual
	// scopes. Defaults to a single space (RFC 6749 §3.3). Set to ","
	// for comma-separated IdPs.
	Separator string `bson:"separator,omitempty" json:"separator,omitempty"`

	// ScopeSource selects whether enforcement reads from per-operation
	// `security:`, the OAS root `security:`, or both. Defaults to
	// "union".
	ScopeSource string `bson:"scopeSource,omitempty" json:"scopeSource,omitempty"`
}

// ScopeCheck toggles the operation-level OAuth 2.0 scope check on an
// operation or MCP primitive. Omitted means enforced; the required
// scopes themselves live in the OAS `security:` array.
type ScopeCheck struct {
	// Enabled enforces the operation's scope check when true. Set it
	// false to exempt the operation (e.g. scopes enforced upstream).
	Enabled bool `bson:"enabled" json:"enabled"`
}

// OAuth2TokenExchange holds RFC 8693 token exchange configuration for
// this scheme. When Enabled, the gateway dispatches inbound tokens to
// one of the configured providers based on the inbound `iss` claim and
// posts an RFC 8693 token-exchange request to that provider's
// tokenEndpoint. The exchanged token replaces the Authorization header
// on the request before it is forwarded upstream.
type OAuth2TokenExchange struct {
	// Enabled is the master switch for token exchange on this scheme.
	// When false, the block is inert.
	Enabled bool `bson:"enabled" json:"enabled"`

	// Providers is the list of IdP entries this scheme can exchange
	// against. Provider selection at request time is by inbound `iss`
	// claim match against Providers[i].Issuers — see SelectExchangeProvider
	// in internal/oauth2common.
	Providers []OAuth2TokenExchangeProvider `bson:"providers,omitempty" json:"providers,omitempty"`
}

// OAuth2TokenExchangeProvider configures one IdP entry. Provider selection
// is by inbound `iss` claim match against Issuers; must be unique across Providers.
type OAuth2TokenExchangeProvider struct {
	// Name is an operator-chosen identifier used in audit logs. Unique within Providers.
	Name string `bson:"name" json:"name"`

	// GrantType selects the grant_type this provider's exchange request uses.
	// Empty or "token-exchange" (default) sends the RFC 8693 token-exchange
	// grant; "jwt-bearer" sends the RFC 7523 jwt-bearer grant with the inbound
	// token as `assertion` and the target rendered into `scope`. The default
	// keeps existing providers unchanged.
	//
	// "id-jag" records an Enterprise-Managed Authorization (ID-JAG) setup: this
	// provider is the identity provider, and TargetServer is the authorization
	// server that issues the access token. No gateway runs id-jag yet: a gateway
	// refuses to load an API that uses it.
	GrantType string `bson:"grantType,omitempty" json:"grantType,omitempty"`

	// StartingCredential is the kind of inbound token shown to the identity
	// provider when GrantType is "id-jag": "id_token" or "access_token".
	// Empty means "id_token". Ignored for other grant types.
	StartingCredential string `bson:"startingCredential,omitempty" json:"startingCredential,omitempty"`

	// ExpectedAudience is the audience Tyk expects in the inbound token when
	// StartingCredential is "access_token". Ignored unless GrantType is "id-jag".
	ExpectedAudience string `bson:"expectedAudience,omitempty" json:"expectedAudience,omitempty"`

	// Issuers is the set of inbound token `iss` values routed to this provider.
	// Must not overlap with issuers on other providers — dispatch would be non-deterministic.
	Issuers []string `bson:"issuers,omitempty" json:"issuers,omitempty"`

	// TokenEndpoint is the IdP token endpoint where Tyk POSTs the
	// RFC 8693 exchange request. Must accept
	// `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`.
	TokenEndpoint string `bson:"tokenEndpoint,omitempty" json:"tokenEndpoint,omitempty"`

	// ClientAuth selects how Tyk authenticates as a confidential
	// client to the IdP on the exchange call.
	ClientAuth *OAuth2ClientAuth `bson:"clientAuth,omitempty" json:"clientAuth,omitempty"`

	// DefaultTarget is the fallback target (audience + scopes) used
	// when the matched operation has no per-op exchange override.
	DefaultTarget *OAuth2DefaultTarget `bson:"defaultTarget,omitempty" json:"defaultTarget,omitempty"`

	// ActorToken makes exchange requests carry `actor_token` when set
	// (RFC 8693 delegation intent). When omitted, requests carry only
	// `subject_token` (impersonation); removing the block reverts to
	// impersonation with no migration.
	ActorToken *OAuth2ActorToken `bson:"actorToken,omitempty" json:"actorToken,omitempty"`

	// Timeout caps each call to TokenEndpoint. Uses Tyk's ReadableDuration ("5s", "100ms").
	// Defaults to 15s when unset.
	Timeout tyktime.ReadableDuration `bson:"timeout,omitempty" json:"timeout,omitempty"`

	// CustomParams are extra form parameters appended to the exchange request.
	// Keys in oauth2ReservedExchangeFormKeys are rejected at API-load time;
	// requested_token_type is one of them (the token-exchange grant always asks
	// for an access token). Values accept env://, secrets://, vault://, consul://
	// prefixes.
	CustomParams map[string]string `bson:"customParams,omitempty" json:"customParams,omitempty"`

	// Cache controls Redis-backed caching of exchanged tokens for this provider.
	Cache *OAuth2ExchangeCache `bson:"cache,omitempty" json:"cache,omitempty"`

	// TargetServer is the authorization server that issues the access token for
	// the upstream when GrantType is "id-jag". Ignored for other grant types.
	TargetServer *OAuth2TargetServer `bson:"targetServer,omitempty" json:"targetServer,omitempty"`
}

// IsJWTBearer reports whether this provider uses the RFC 7523 jwt-bearer
// grant. An empty GrantType defaults to RFC 8693 token-exchange.
func (p *OAuth2TokenExchangeProvider) IsJWTBearer() bool {
	return p != nil && p.GrantType == OAuth2ProviderGrantJWTBearer
}

// IsIDJAG reports whether this provider holds an ID-JAG setup.
func (p *OAuth2TokenExchangeProvider) IsIDJAG() bool {
	return p != nil && p.GrantType == OAuth2ProviderGrantIDJAG
}

// OAuth2TargetServer configures the authorization server that issues access
// tokens for the upstream in an ID-JAG setup.
type OAuth2TargetServer struct {
	// TokenEndpoint is the token endpoint of the target authorization server.
	TokenEndpoint string `bson:"tokenEndpoint,omitempty" json:"tokenEndpoint,omitempty"`

	// ClientAuth selects how Tyk authenticates to the target authorization server.
	ClientAuth *OAuth2ClientAuth `bson:"clientAuth,omitempty" json:"clientAuth,omitempty"`
}

// OAuth2ActorToken describes how Tyk obtains the actor token sent on the
// exchange request. Exactly one source sub-block is used, selected by Source.
type OAuth2ActorToken struct {
	// Source: client_credentials | header | static.
	Source string `bson:"source" json:"source"`

	// ActorTokenType is the RFC 8693 token-type URN advertised for the actor
	// token. Empty defaults to urn:ietf:params:oauth:token-type:access_token,
	// the interoperable choice (PingOne/PingAM reject :jwt on the actor token).
	// Operators targeting an RFC-strict IdP may set :jwt. Not surfaced in the UI.
	ActorTokenType string `bson:"actorTokenType,omitempty" json:"actorTokenType,omitempty"`

	// ClientCredentials — used when Source=="client_credentials".
	ClientCredentials *OAuth2ActorClientCredentials `bson:"clientCredentials,omitempty" json:"clientCredentials,omitempty"`

	// Header — used when Source=="header".
	Header *OAuth2ActorHeader `bson:"header,omitempty" json:"header,omitempty"`

	// Static — used when Source=="static". Testing only.
	Static *OAuth2ActorStatic `bson:"static,omitempty" json:"static,omitempty"`

	// RequireMayAct makes the gateway verify, when true, that the inbound
	// subject token carries a `may_act` claim (RFC 8693 §4.4) authorizing the
	// configured actor BEFORE calling the IdP — a clear 403 instead of an
	// opaque IdP rejection. Defaults false: the IdP is the authoritative
	// enforcement point, and multi-hop/central-policy tokens (e.g. PingFederate
	// TEPP) may legitimately carry no `may_act`.
	RequireMayAct *bool `bson:"requireMayAct,omitempty" json:"requireMayAct,omitempty"`
}

// OAuth2ActorClientCredentials drives the OAuth2 client_credentials flow Tyk
// uses to mint a gateway-as-actor token. The acquired token is cached for its
// own lifetime. ClientSecret accepts env://, secrets://, vault://, consul://.
type OAuth2ActorClientCredentials struct {
	// TokenEndpoint is the IdP token endpoint used to mint the actor token.
	TokenEndpoint string `bson:"tokenEndpoint" json:"tokenEndpoint"`

	// ClientID is the OAuth2 client identifier the gateway presents when
	// acquiring its own actor token.
	ClientID string `bson:"clientId" json:"clientId"`

	// ClientSecret accepts env://, secrets://, vault:// and consul:// prefixes.
	ClientSecret string `bson:"clientSecret,omitempty" json:"clientSecret,omitempty"`

	// Scopes are requested on the client-credentials call that mints the
	// actor token.
	Scopes []string `bson:"scopes,omitempty" json:"scopes,omitempty"`
}

// OAuth2ActorHeader pulls the actor token from a request header presented by
// the upstream caller. Strip defaults true (don't leak to backend); Required
// defaults true (no silent fallback to impersonation).
type OAuth2ActorHeader struct {
	// Name is the request header name. Defaults to "X-Actor-Token".
	Name string `bson:"name,omitempty" json:"name,omitempty"`
	// Strip removes the header from the proxied request. Defaults true.
	Strip *bool `bson:"strip,omitempty" json:"strip,omitempty"`
	// Required rejects requests missing the header. Defaults true.
	Required *bool `bson:"required,omitempty" json:"required,omitempty"`
}

// OAuth2ActorStatic carries a pre-configured static actor token. Testing only —
// static tokens don't rotate. Token accepts env://, secrets://, vault://, consul://.
type OAuth2ActorStatic struct {
	// Token is a fixed actor token sent verbatim on every exchange. Testing
	// only - it does not refresh and will fail once the token expires.
	Token string `bson:"token" json:"token"`
}

// OAuth2ExchangeCache controls caching of exchanged tokens per provider.
type OAuth2ExchangeCache struct {
	// Enabled turns on Redis-backed caching of exchanged tokens for this provider.
	Enabled bool `bson:"enabled" json:"enabled"`
	// Mode selects how the cache TTL is derived: "derived" (from the exchanged
	// token's expiry) or "static" (the fixed Timeout). Defaults to derived.
	Mode string `bson:"mode,omitempty" json:"mode,omitempty"`
	// MaxTimeout caps the TTL in derived mode (e.g. "5m").
	MaxTimeout tyktime.ReadableDuration `bson:"maxTimeout,omitempty" json:"maxTimeout,omitempty"`
	// Timeout is the fixed cache TTL in static mode (e.g. "2m").
	Timeout tyktime.ReadableDuration `bson:"timeout,omitempty" json:"timeout,omitempty"`
	// SafetyMargin is shaved from the computed TTL to avoid serving near-expired
	// tokens. Defaults to 30s.
	SafetyMargin tyktime.ReadableDuration `bson:"safetyMargin,omitempty" json:"safetyMargin,omitempty"`
}

// OAuth2ClientAuth describes how Tyk authenticates to the IdP token endpoint.
// ClientSecret accepts env://, secrets://, vault://, consul:// prefixes.
type OAuth2ClientAuth struct {
	// Method selects the client-auth scheme. Supported values:
	//   - "client_secret_basic" (RFC 6749 §2.3.1) — credentials in the
	//     HTTP Authorization header.
	//   - "client_secret_post" (RFC 6749 §2.3.1) — credentials in the
	//     form body.
	//   - "private_key_jwt" (OIDC Core §9) — a signed client-assertion JWT
	//     authenticated by a certificate referenced via CertID; no shared
	//     secret.
	// Empty string defaults to client_secret_basic.
	Method string `bson:"method,omitempty" json:"method,omitempty"`
	// ClientID is the OAuth2 client identifier Tyk presents to the IdP token endpoint.
	ClientID string `bson:"clientId,omitempty" json:"clientId,omitempty"`
	// ClientSecret accepts env://, secrets://, vault://, consul:// prefixes.
	ClientSecret string `bson:"clientSecret,omitempty" json:"clientSecret,omitempty"`
	// CertID references a certificate (with private key) in the gateway
	// certificate store used to sign the private_key_jwt client assertion.
	// Required when Method is private_key_jwt; ignored otherwise.
	CertID string `bson:"certId,omitempty" json:"certId,omitempty"`
}

// OAuth2DefaultTarget is the fallback audience and scopes when no per-op override is set.
type OAuth2DefaultTarget struct {
	// Audience is the default target audience requested for the exchanged token.
	Audience string `bson:"audience,omitempty" json:"audience,omitempty"`
	// Scopes is the default set of scopes requested for the exchanged token.
	Scopes []string `bson:"scopes,omitempty" json:"scopes,omitempty"`
	// Resources are the RFC 8707 resource indicators sent as repeated `resource`
	// parameters. Values are sent as configured: RFC 8707 expects absolute URIs,
	// but IdPs such as ADFS or Azure AD v1 take a non-URI value (an application
	// ID), so any non-empty value without whitespace, control characters or a
	// fragment (`#`) is accepted. When empty, the audience is sent as the
	// resource only if it is an absolute http(s) URL without a fragment.
	// Not allowed on a jwt-bearer provider, whose grant has no resource parameter.
	Resources []string `bson:"resources,omitempty" json:"resources,omitempty"`
}

// OAuth2Exchange is the per-operation audience/scopes override for token exchange.
//
// Scope resolution (most-specific wins):
//  1. Enabled=true, Scopes non-empty — explicit per-op list.
//  2. Enabled=true, Scopes empty — inferred from the operation's security: requirement (RFC 8693 §4.5.5).
//  3. provider.DefaultTarget — used when no per-op block is active (Enabled nil or false).
type OAuth2Exchange struct {
	// Enabled activates this per-operation override; nil or false falls back to
	// the provider's DefaultTarget.
	Enabled *bool `bson:"enabled,omitempty" json:"enabled,omitempty"`
	// Audience is the target audience requested for this operation's exchanged token.
	Audience string `bson:"audience,omitempty" json:"audience,omitempty"`
	// Scopes is the explicit scope list for this operation; when empty the scopes
	// are inferred from the operation's security: requirement (RFC 8693 §4.5.5).
	Scopes []string `bson:"scopes,omitempty" json:"scopes,omitempty"`
	// Resources are the RFC 8707 resource indicators for this operation; when
	// non-empty they replace the provider's defaultTarget.resources. Values
	// follow the same rules as defaultTarget.resources. Ignored when the request
	// is served by a jwt-bearer provider, and rejected when every provider is
	// jwt-bearer.
	Resources []string `bson:"resources,omitempty" json:"resources,omitempty"`
}

// IsActive reports whether this per-op exchange block is active (requires explicit Enabled=true).
func (e *OAuth2Exchange) IsActive() bool {
	return e != nil && e.Enabled != nil && *e.Enabled
}

// InfersScopesFromSecurity reports whether the block uses the inbound security: scopes as fallback.
func (e *OAuth2Exchange) InfersScopesFromSecurity() bool {
	return e != nil && e.Enabled != nil && *e.Enabled && len(e.Scopes) == 0
}

// ScopeSource constants for OAuth2ScopeCheck.ScopeSource.
const (
	OAuth2ScopeSourceOperation = "operation"
	OAuth2ScopeSourceGlobal    = "global"
	OAuth2ScopeSourceUnion     = "union"
)

// Wire-protocol constants for WWW-Authenticate challenges, JSON error bodies,
// and RFC 8693 form fields. Owned here so downstream packages (internal/oauth2common,
// ee/middleware/oauth2tokenexchange) can import them without a circular dependency.
const (
	// RFC 6750 §3.1 error codes.
	OAuth2ErrInsufficientScope = "insufficient_scope"
	OAuth2ErrInvalidToken      = "invalid_token"

	// Token-exchange error codes.
	OAuth2ErrExchangeFailed     = "exchange_failed"
	OAuth2ErrNoMatchingProvider = "no_matching_provider"
	OAuth2ErrMisconfigured      = "misconfigured"
	OAuth2ErrActorNotAuthorized = "actor_not_authorized"

	// jwt-bearer step-up relay: the IdP's back-channel error code and the
	// front-channel challenge the gateway re-emits it as.
	OAuth2ErrInteractionRequired = "interaction_required"
	OAuth2ErrInsufficientClaims  = "insufficient_claims"
	OAuth2FieldClaims            = "claims"
	OAuth2FieldAuthorizationURI  = "authorization_uri"

	OAuth2AuthSchemeBearer = "Bearer" // RFC 6750 §2.1

	// RFC 8693 form keys.
	OAuth2FormGrantType           = "grant_type"
	OAuth2FormSubjectToken        = "subject_token"
	OAuth2FormSubjectTokenType    = "subject_token_type"
	OAuth2FormRequestedTokenType  = "requested_token_type"
	OAuth2FormAudience            = "audience"
	OAuth2FormResource            = "resource"
	OAuth2FormScope               = "scope"
	OAuth2FormActorToken          = "actor_token"
	OAuth2FormActorTokenType      = "actor_token_type"
	OAuth2FormClientID            = "client_id"
	OAuth2FormClientSecret        = "client_secret"
	OAuth2FormClientAssertion     = "client_assertion"
	OAuth2FormClientAssertionType = "client_assertion_type"

	// RFC 7523 jwt-bearer form key: the inbound token travels as `assertion`.
	OAuth2FormAssertion = "assertion"

	// RFC 8693 / RFC 7523 grant URNs, plus the plain client_credentials grant
	// used for actor-token acquisition.
	OAuth2GrantTypeTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	OAuth2GrantTypeJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	OAuth2GrantTypeClientCredentials = "client_credentials"
	OAuth2TokenTypeAccessToken       = "urn:ietf:params:oauth:token-type:access_token"
	OAuth2TokenTypeJWT               = "urn:ietf:params:oauth:token-type:jwt"

	// OAuth2TokenExchangeProvider.GrantType values. token-exchange and jwt-bearer
	// are the last segment of the grant URN each one selects; id-jag names the
	// two-step ID-JAG exchange.
	OAuth2ProviderGrantTokenExchange = "token-exchange"
	OAuth2ProviderGrantJWTBearer     = "jwt-bearer"
	OAuth2ProviderGrantIDJAG         = "id-jag"

	// OAuth2TokenExchangeProvider.StartingCredential values.
	OAuth2StartingCredentialIDToken     = "id_token"
	OAuth2StartingCredentialAccessToken = "access_token"

	// OAuth2IssuerRegexPrefix marks an issuers entry as a regular expression
	// matched against the inbound token's iss; entries without it keep
	// exact-match semantics.
	OAuth2IssuerRegexPrefix = "regex:"

	// OAuth2ClientAuth.Method values, aliased from package apidef so the classic
	// and OAS formats share one set of constants (apidef cannot import apidef/oas).
	OAuth2ClientAuthBasic         = apidef.OAuth2ClientAuthBasic
	OAuth2ClientAuthPost          = apidef.OAuth2ClientAuthPost
	OAuth2ClientAuthPrivateKeyJWT = "private_key_jwt"

	// client_assertion_type value for the private_key_jwt method (RFC 7523 §2.2).
	OAuth2ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	// OAuth2ExchangeCache.Mode values.
	OAuth2CacheModeDerived = "derived"
	OAuth2CacheModeStatic  = "static"

	// OAuth2ActorToken.Source values, plus the synthesized actor identifier
	// used for the impersonation (no-delegation) case.
	OAuth2ActorSourceClientCredentials = "client_credentials"
	OAuth2ActorSourceHeader            = "header"
	OAuth2ActorSourceStatic            = "static"
	OAuth2ActorImpersonation           = "impersonation"

	// JWT standard claim keys.
	OAuth2ClaimIss = "iss"
	OAuth2ClaimSub = "sub"
	OAuth2ClaimExp = "exp"
	OAuth2ClaimAzp = "azp"
	// OAuth2ClaimMayAct is the RFC 8693 §4.4 may_act claim; OAuth2ClaimClientID
	// is the alternate identity member the gateway accepts inside it.
	OAuth2ClaimMayAct   = "may_act"
	OAuth2ClaimClientID = "client_id"

	// OAuth2 response / WWW-Authenticate field names.
	OAuth2FieldError            = "error"
	OAuth2FieldErrorDescription = "error_description"
	OAuth2FieldResourceMetadata = "resource_metadata"

	// Tyk-extended IdP error body fields.
	OAuth2FieldIdpError            = "idp_error"
	OAuth2FieldIdpErrorDescription = "idp_error_description"
)

// oauth2ReservedExchangeFormKeys are the form parameters Tyk sets itself under
// the RFC 8693 token-exchange grant. CustomParams may not shadow them — it
// would corrupt the wire shape.
var oauth2ReservedExchangeFormKeys = map[string]struct{}{
	OAuth2FormGrantType:           {},
	OAuth2FormSubjectToken:        {},
	OAuth2FormSubjectTokenType:    {},
	OAuth2FormRequestedTokenType:  {},
	OAuth2FormAudience:            {},
	OAuth2FormResource:            {},
	OAuth2FormScope:               {},
	OAuth2FormActorToken:          {},
	OAuth2FormActorTokenType:      {},
	OAuth2FormClientID:            {},
	OAuth2FormClientSecret:        {},
	OAuth2FormClientAssertion:     {},
	OAuth2FormClientAssertionType: {},
}

// oauth2ReservedJWTBearerFormKeys are the form parameters Tyk sets itself under
// the RFC 7523 jwt-bearer grant. Reservation is per grant: keys this grant does
// not emit (audience, resource, subject_token, …) are legal custom params here.
var oauth2ReservedJWTBearerFormKeys = map[string]struct{}{
	OAuth2FormGrantType:           {},
	OAuth2FormAssertion:           {},
	OAuth2FormScope:               {},
	OAuth2FormClientID:            {},
	OAuth2FormClientSecret:        {},
	OAuth2FormClientAssertion:     {},
	OAuth2FormClientAssertionType: {},
}

// Grant labels naming the spec whose reserved wire keys a provider protects,
// used in customParams validation errors.
const (
	grantLabelTokenExchange = "RFC 8693"
	grantLabelJWTBearer     = "RFC 7523 jwt-bearer"
)

// ValidateOAuth2Schemes enforces token-exchange invariants across all configured
// oauth2 schemes: non-empty providers when enabled, unique names, no overlapping
// issuers within a scheme, non-empty tokenEndpoint and clientId, no reserved customParams keys.
func (s *OAS) ValidateOAuth2Schemes() error {
	tykAuth := s.getTykAuthentication()
	if tykAuth == nil || tykAuth.SecuritySchemes == nil {
		return nil
	}
	overrides := s.activeExchangeOverrides()
	for name, scheme := range tykAuth.SecuritySchemes {
		cfg := asOAuth2Scheme(scheme)
		if cfg == nil || cfg.IsEmpty() {
			continue
		}
		if err := validateOAuth2ScopeCheck(name, cfg.ScopeCheck); err != nil {
			return err
		}
		if err := validateOAuth2TokenExchange(name, cfg.TokenExchange, overrides); err != nil {
			return err
		}
	}
	return nil
}

// exchangeOverride is an enabled per-operation or per-primitive exchange block,
// labelled by the operationID or primitive name that owns it.
type exchangeOverride struct {
	label     string
	audience  string
	resources []string
}

// activeExchangeOverrides collects every enabled exchange override in the
// document, sorted by label so validation errors are deterministic.
func (s *OAS) activeExchangeOverrides() []exchangeOverride {
	mw := s.GetTykMiddleware()
	if mw == nil {
		return nil
	}
	var out []exchangeOverride
	add := func(label string, ex *OAuth2Exchange) {
		if ex.IsActive() {
			out = append(out, exchangeOverride{label: label, audience: ex.Audience, resources: ex.Resources})
		}
	}
	for label, op := range mw.Operations {
		if op != nil {
			add(label, op.Exchange)
		}
	}
	for _, prims := range []MCPPrimitives{mw.McpTools, mw.McpResources, mw.McpPrompts} {
		for label, prim := range prims {
			if prim != nil {
				add(label, prim.Exchange)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].label < out[j].label })
	return out
}

// validateOAuth2ScopeCheck rejects an enabled scopeCheck whose scopeSource is
// outside the supported set. An empty scopeSource is valid and resolves to
// "union" at enforcement time.
func validateOAuth2ScopeCheck(schemeName string, sc *OAuth2ScopeCheck) error {
	if sc == nil || !sc.Enabled || sc.ScopeSource == "" {
		return nil
	}
	switch sc.ScopeSource {
	case OAuth2ScopeSourceOperation, OAuth2ScopeSourceGlobal, OAuth2ScopeSourceUnion:
		return nil
	default:
		return fmt.Errorf("oauth2 scheme %q: scopeCheck.scopeSource %q is invalid (expected %q, %q or %q)",
			schemeName, sc.ScopeSource,
			OAuth2ScopeSourceOperation, OAuth2ScopeSourceGlobal, OAuth2ScopeSourceUnion)
	}
}

func validateOAuth2TokenExchange(schemeName string, te *OAuth2TokenExchange, overrides []exchangeOverride) error {
	if te == nil || !te.Enabled {
		return nil
	}
	if len(te.Providers) == 0 {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.enabled is true but providers[] is empty", schemeName)
	}
	seenNames := make(map[string]struct{}, len(te.Providers))
	issuerOwner := make(map[string]string, len(te.Providers))
	for i := range te.Providers {
		if err := validateOAuth2ExchangeProvider(schemeName, i, &te.Providers[i], seenNames, issuerOwner); err != nil {
			return err
		}
	}
	if err := validateExchangeResources(schemeName, te.Providers, overrides); err != nil {
		return err
	}
	return validateExchangeAudience(schemeName, te.Providers, overrides)
}

// validateExchangeResources requires every configured resource to be a value
// that can be sent as a resource parameter (see IsValidResourceValue), and
// rejects resources on a jwt-bearer provider's defaultTarget, whose grant has
// no resource parameter. Overrides are not tied to a provider, so a jwt-bearer
// provider simply ignores theirs, unless every provider is jwt-bearer: then an
// override's resources could never be sent and the document is rejected.
func validateExchangeResources(schemeName string, providers []OAuth2TokenExchangeProvider, overrides []exchangeOverride) error {
	allJWTBearer := len(providers) > 0
	for i := range providers {
		p := &providers[i]
		if !p.IsJWTBearer() {
			allJWTBearer = false
		}
		if p.DefaultTarget == nil || len(p.DefaultTarget.Resources) == 0 {
			continue
		}
		if p.IsJWTBearer() {
			return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q uses the %q grant, which sends no resource; remove defaultTarget.resources",
				schemeName, p.Name, OAuth2ProviderGrantJWTBearer)
		}
		for _, r := range p.DefaultTarget.Resources {
			if !IsValidResourceValue(r) {
				return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q defaultTarget.resources entry %q %s",
					schemeName, p.Name, r, invalidResourceReason)
			}
		}
	}
	for _, o := range overrides {
		if len(o.resources) > 0 && allJWTBearer {
			return fmt.Errorf("oauth2 scheme %q: exchange on %q sets resources, but every tokenExchange provider uses the %q grant, which sends no resource; remove resources",
				schemeName, o.label, OAuth2ProviderGrantJWTBearer)
		}
		for _, r := range o.resources {
			if !IsValidResourceValue(r) {
				return fmt.Errorf("oauth2 scheme %q: exchange on %q resources entry %q %s",
					schemeName, o.label, r, invalidResourceReason)
			}
		}
	}
	return nil
}

// invalidResourceReason completes the validation error for a resources entry
// rejected by IsValidResourceValue.
const invalidResourceReason = "is empty or contains whitespace, a control character or a fragment"

// validateExchangeAudience rejects a config that cannot resolve an audience
// anywhere: every provider is RFC 8693 with no defaultTarget.audience and no
// active override sets one. An audience-less override beside a resolvable
// sibling is left to fail at request time — rejecting the document would take
// the working endpoints offline too.
func validateExchangeAudience(schemeName string, providers []OAuth2TokenExchangeProvider, overrides []exchangeOverride) error {
	for i := range providers {
		p := &providers[i]
		if p.IsJWTBearer() || p.IsIDJAG() || (p.DefaultTarget != nil && p.DefaultTarget.Audience != "") {
			return nil
		}
	}
	if len(overrides) == 0 {
		return nil
	}
	for _, o := range overrides {
		if o.audience != "" {
			return nil
		}
	}
	return fmt.Errorf("oauth2 scheme %q: exchange on %q resolves no audience — every tokenExchange provider uses the %q grant and none sets defaultTarget.audience; set an audience on this exchange block or a provider defaultTarget.audience",
		schemeName, overrides[0].label, OAuth2ProviderGrantTokenExchange)
}

// validateOAuth2ExchangeProvider validates a single token-exchange provider and
// records its name / issuers into the per-scheme dedup maps.
func validateOAuth2ExchangeProvider(schemeName string, i int, p *OAuth2TokenExchangeProvider, seenNames map[string]struct{}, issuerOwner map[string]string) error {
	if p.Name == "" {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.providers[%d].name is required", schemeName, i)
	}
	if _, dup := seenNames[p.Name]; dup {
		return fmt.Errorf("oauth2 scheme %q: duplicate tokenExchange.provider name %q", schemeName, p.Name)
	}
	seenNames[p.Name] = struct{}{}
	if err := validateExchangeGrantType(schemeName, p); err != nil {
		return err
	}
	if err := validateIDJAGSettings(schemeName, p); err != nil {
		return err
	}
	if err := validateExchangeTokenEndpoint(schemeName, p); err != nil {
		return err
	}
	if p.ClientAuth == nil || p.ClientAuth.ClientID == "" {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q has empty clientAuth.clientId", schemeName, p.Name)
	}
	if err := validateExchangeClientAuth(schemeName, p); err != nil {
		return err
	}
	if err := validateExchangeIssuers(schemeName, p, issuerOwner); err != nil {
		return err
	}
	if err := validateExchangeCustomParams(schemeName, p); err != nil {
		return err
	}
	if err := validateExchangeCacheMode(schemeName, p); err != nil {
		return err
	}
	return validateOAuth2ActorToken(schemeName, p)
}

// tokenEndpointContextVarPrefix marks a $tyk_context.* request-time variable in
// a tokenEndpoint; its presence defers structural URL validation to request time.
const tokenEndpointContextVarPrefix = "$tyk_context."

// validateExchangeTokenEndpoint requires a non-empty, absolute http(s)
// tokenEndpoint. It rejects non-HTTP SSRF vectors (file://, gopher://, …) but
// deliberately does not apply host-level egress (private-IP) restrictions: the
// API definition is admin-controlled and internal IdPs legitimately live on
// private networks — mirrors the gateway's JWKS-fetch SSRF posture.
// $tyk_context.* variables may appear anywhere in the string; they resolve at
// request time and are not validated here.
func validateExchangeTokenEndpoint(schemeName string, p *OAuth2TokenExchangeProvider) error {
	if p.TokenEndpoint == "" {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q has empty tokenEndpoint", schemeName, p.Name)
	}
	// A $tyk_context.* variable can sit anywhere in the endpoint — including the
	// scheme or host — and only resolves at request time, so a templated value
	// cannot be structurally validated at load. The resolved value is re-checked
	// with IsAbsoluteHTTPURL at request time.
	if strings.Contains(p.TokenEndpoint, tokenEndpointContextVarPrefix) {
		return nil
	}
	if !IsAbsoluteHTTPURL(p.TokenEndpoint) {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q tokenEndpoint must be an absolute http(s) URL", schemeName, p.Name)
	}
	return nil
}

// IsAbsoluteHTTPURL reports whether s is an absolute http(s) URL with a host. It
// rejects non-HTTP SSRF vectors (file://, gopher://, …) but applies no host-level
// egress restriction. Used to validate a tokenEndpoint both at load and, once a
// $tyk_context.* template has resolved, at request time.
func IsAbsoluteHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// IsResourceIndicator reports whether an audience is also sent as the RFC 8707
// resource when no explicit resources are configured: only an absolute http(s)
// URL with a host and no fragment qualifies. Logical audiences that merely
// parse as URIs (api:orders, localhost:8080, system:serviceaccount:ns:sa) are
// not derived; an operator who needs them sent as resource lists them in
// resources explicitly.
func IsResourceIndicator(s string) bool {
	return isResourceSafe(s) && IsAbsoluteHTTPURL(s)
}

// IsValidResourceValue reports whether s may be configured in resources: any
// non-empty value without whitespace, control characters or a fragment. It is
// deliberately looser than an RFC 8707 absolute URI so IdPs that take a
// non-URI resource (ADFS, Azure AD v1 application IDs) remain reachable.
func IsValidResourceValue(s string) bool {
	return s != "" && isResourceSafe(s)
}

// isResourceSafe rejects a fragment and any whitespace or control character.
func isResourceSafe(s string) bool {
	return !strings.Contains(s, "#") && strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// validateExchangeClientAuth validates the client-authentication method.
// Secret methods (basic/post, and the empty default) are accepted as-is;
// private_key_jwt additionally requires a certId to sign the client assertion;
// any other method is rejected at config load rather than at the first call.
func validateExchangeClientAuth(schemeName string, p *OAuth2TokenExchangeProvider) error {
	switch p.ClientAuth.Method {
	case "", OAuth2ClientAuthBasic, OAuth2ClientAuthPost:
		return nil
	case OAuth2ClientAuthPrivateKeyJWT:
		if p.ClientAuth.CertID == "" {
			return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q clientAuth.method %q requires a certId to sign the client assertion",
				schemeName, p.Name, OAuth2ClientAuthPrivateKeyJWT)
		}
		return nil
	default:
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q clientAuth.method %q is unsupported; valid values are %q, %q and %q",
			schemeName, p.Name, p.ClientAuth.Method, OAuth2ClientAuthBasic, OAuth2ClientAuthPost, OAuth2ClientAuthPrivateKeyJWT)
	}
}

// validateExchangeIssuers rejects an issuer claimed by more than one provider
// and records each non-empty issuer's owning provider into issuerOwner. An
// entry with the regex: prefix must compile and be ^…$-anchored; regex entries
// are excluded from the cross-provider overlap check (dispatch order decides).
func validateExchangeIssuers(schemeName string, p *OAuth2TokenExchangeProvider, issuerOwner map[string]string) error {
	for _, iss := range p.Issuers {
		if iss == "" {
			continue
		}
		if pattern, isRegex := strings.CutPrefix(iss, OAuth2IssuerRegexPrefix); isRegex {
			if err := validateIssuerRegex(schemeName, p.Name, pattern); err != nil {
				return err
			}
			continue
		}
		if owner, dup := issuerOwner[iss]; dup {
			return fmt.Errorf("oauth2 scheme %q: duplicate issuer %q configured on tokenExchange.providers %q and %q", schemeName, iss, owner, p.Name)
		}
		issuerOwner[iss] = p.Name
	}
	return nil
}

// Regex anchors required on a regex: issuer pattern.
const (
	regexAnchorStart = "^"
	regexAnchorEnd   = "$"
)

// validateIssuerRegex requires a regex: issuer pattern to be explicitly anchored
// so a tenant pattern cannot accidentally match inside a longer, attacker-chosen
// issuer value, and to compile.
func validateIssuerRegex(schemeName, providerName, pattern string) error {
	if !strings.HasPrefix(pattern, regexAnchorStart) || !strings.HasSuffix(pattern, regexAnchorEnd) {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q issuers regex %q must be anchored (^…$)", schemeName, providerName, pattern)
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q issuers regex %q does not compile: %v", schemeName, providerName, pattern, err)
	}
	return nil
}

// validateExchangeGrantType rejects an unknown provider grantType. Empty is
// valid and resolves to token-exchange.
func validateExchangeGrantType(schemeName string, p *OAuth2TokenExchangeProvider) error {
	switch p.GrantType {
	case "", OAuth2ProviderGrantTokenExchange, OAuth2ProviderGrantJWTBearer, OAuth2ProviderGrantIDJAG:
		return nil
	default:
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q grantType %q is invalid; valid values are %q, %q and %q",
			schemeName, p.Name, p.GrantType, OAuth2ProviderGrantTokenExchange, OAuth2ProviderGrantJWTBearer, OAuth2ProviderGrantIDJAG)
	}
}

// validateIDJAGSettings rejects values Tyk does not know in the settings only
// the id-jag grant uses. A setting left empty is accepted, so an unfinished
// setup can be saved.
func validateIDJAGSettings(schemeName string, p *OAuth2TokenExchangeProvider) error {
	if !p.IsIDJAG() {
		return nil
	}
	switch p.StartingCredential {
	case "", OAuth2StartingCredentialIDToken, OAuth2StartingCredentialAccessToken:
	default:
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q startingCredential %q is invalid; valid values are %q and %q",
			schemeName, p.Name, p.StartingCredential, OAuth2StartingCredentialIDToken, OAuth2StartingCredentialAccessToken)
	}

	target := p.TargetServer
	if target == nil {
		return nil
	}
	if target.TokenEndpoint != "" &&
		!strings.Contains(target.TokenEndpoint, tokenEndpointContextVarPrefix) &&
		!IsAbsoluteHTTPURL(target.TokenEndpoint) {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q targetServer.tokenEndpoint must be an absolute http(s) URL", schemeName, p.Name)
	}
	if target.ClientAuth == nil {
		return nil
	}
	switch target.ClientAuth.Method {
	case "", OAuth2ClientAuthBasic, OAuth2ClientAuthPost, OAuth2ClientAuthPrivateKeyJWT:
		return nil
	default:
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q targetServer.clientAuth.method %q is unsupported; valid values are %q, %q and %q",
			schemeName, p.Name, target.ClientAuth.Method, OAuth2ClientAuthBasic, OAuth2ClientAuthPost, OAuth2ClientAuthPrivateKeyJWT)
	}
}

// validateExchangeCustomParams rejects customParams that would override a wire
// key the gateway sets under the provider's grant.
func validateExchangeCustomParams(schemeName string, p *OAuth2TokenExchangeProvider) error {
	reservedKeys, grantLabel := oauth2ReservedExchangeFormKeys, grantLabelTokenExchange
	if p.IsJWTBearer() {
		reservedKeys, grantLabel = oauth2ReservedJWTBearerFormKeys, grantLabelJWTBearer
	}
	for key := range p.CustomParams {
		if _, reserved := reservedKeys[key]; reserved {
			return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q customParams cannot override reserved %s wire key %q", schemeName, p.Name, grantLabel, key)
		}
	}
	return nil
}

// validateOAuth2ActorToken enforces that the actorToken block is only used
// with the token-exchange grant (RFC 7523 jwt-bearer has no actor parameter),
// names a valid source, carries the sub-block that source requires, and
// advertises an allowed actor_token_type URN. A no-op when no actor token is
// configured (impersonation).
func validateOAuth2ActorToken(schemeName string, p *OAuth2TokenExchangeProvider) error {
	at := p.ActorToken
	if at == nil {
		return nil
	}
	providerName := p.Name
	if p.IsJWTBearer() {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q actorToken is not supported with grantType %q (the jwt-bearer grant has no actor parameter); remove the actorToken block or use grantType %q",
			schemeName, providerName, OAuth2ProviderGrantJWTBearer, OAuth2ProviderGrantTokenExchange)
	}
	if at.ActorTokenType != "" &&
		at.ActorTokenType != OAuth2TokenTypeAccessToken && at.ActorTokenType != OAuth2TokenTypeJWT {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q actorToken.actorTokenType %q is invalid; valid values are %q and %q",
			schemeName, providerName, at.ActorTokenType, OAuth2TokenTypeAccessToken, OAuth2TokenTypeJWT)
	}
	switch at.Source {
	case OAuth2ActorSourceClientCredentials:
		if at.ClientCredentials == nil || at.ClientCredentials.TokenEndpoint == "" || at.ClientCredentials.ClientID == "" {
			return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q actorToken.source=client_credentials requires clientCredentials.tokenEndpoint and clientId", schemeName, providerName)
		}
		// Rejected at load for the same reason as the exchange tokenEndpoint:
		// non-HTTP schemes (file://, gopher://, …) are not valid IdP endpoints.
		// Unlike that endpoint this one takes no $tyk_context.* template, so it
		// is always structurally checkable here.
		if !IsAbsoluteHTTPURL(at.ClientCredentials.TokenEndpoint) {
			return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q actorToken.clientCredentials.tokenEndpoint must be an absolute http(s) URL", schemeName, providerName)
		}
	case OAuth2ActorSourceStatic:
		if at.Static == nil || at.Static.Token == "" {
			return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q actorToken.source=static requires static.token", schemeName, providerName)
		}
	case OAuth2ActorSourceHeader:
		// header sub-block is optional; defaults apply (X-Actor-Token, strip+required true).
	default:
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q actorToken.source %q is invalid; valid values are %q, %q, %q",
			schemeName, providerName, at.Source, OAuth2ActorSourceClientCredentials, OAuth2ActorSourceHeader, OAuth2ActorSourceStatic)
	}
	return nil
}

// validateExchangeCacheMode rejects an unknown cache.mode; empty mode is valid
// and defaults to derived.
func validateExchangeCacheMode(schemeName string, p *OAuth2TokenExchangeProvider) error {
	if p.Cache != nil && p.Cache.Mode != "" &&
		p.Cache.Mode != OAuth2CacheModeDerived && p.Cache.Mode != OAuth2CacheModeStatic {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q cache.mode %q is invalid; valid values are %q and %q",
			schemeName, p.Name, p.Cache.Mode, OAuth2CacheModeDerived, OAuth2CacheModeStatic)
	}
	return nil
}

// HasContent reports whether the OAuth2 block carries operator
// configuration. The master Enabled toggle qualifies, as does any
// configured sub-block (e.g. scopeCheck). Sub-block presence lets the
// map-probe disambiguator distinguish this scheme from a legacy OAuth
// or ExternalOAuth scheme stored as a raw map.
func (o *OAuth2) HasContent() bool {
	if o == nil {
		return false
	}
	if o.Enabled {
		return true
	}
	return o.ScopeCheck != nil || o.ProtectedResourceMetadata != nil || o.TokenExchange != nil
}

// IsEmpty is the inverse of HasContent. Used at fill time to decide
// whether to materialise the OAS-side scheme.
func (o *OAuth2) IsEmpty() bool {
	return !o.HasContent()
}

// fillOAuth2 walks the configured Tyk security schemes and materialises
// any *OAuth2 entries (typed or stored as a raw map after JSON round
// trip) into the public OAS document. Raw maps are recognised by the
// presence of an oauth2 sub-block key (see mapHasOAuth2SubBlock).
func (s *OAS) fillOAuth2() {
	tykAuth := s.getTykAuthentication()
	if tykAuth == nil || tykAuth.SecuritySchemes == nil {
		return
	}

	for name, scheme := range tykAuth.SecuritySchemes {
		oauth2 := asOAuth2Scheme(scheme)
		if oauth2 == nil {
			continue
		}
		if oauth2.IsEmpty() {
			continue
		}

		// Normalise the cached representation back into the map so
		// future reads return the typed struct.
		tykAuth.SecuritySchemes[name] = oauth2

		// Configured-but-disabled: keep in the Tyk extension so the
		// operator's settings round-trip, but do not advertise the
		// scheme in the public OAS document.
		if !oauth2.Enabled {
			continue
		}

		s.fillOAuth2OASScheme(name, oauth2)
		s.appendSecurity(name)
	}
}

// asOAuth2Scheme returns the typed *OAuth2 view of a raw security
// scheme entry, or nil if the entry is not a OAS-native oauth2 scheme.
// Distinguishing it from a legacy OAuth / ExternalOAuth map relies on
// the presence of a sub-block key (e.g. scopeCheck). A raw
// `{enabled:true}` map alone is shape-ambiguous with legacy schemes
// and is not recognised here — operators who want the OAS-native oauth2
// scheme must configure at least one sub-block.
func asOAuth2Scheme(scheme interface{}) *OAuth2 {
	if scheme == nil {
		return nil
	}
	if v, ok := scheme.(*OAuth2); ok {
		return v
	}
	m, ok := scheme.(map[string]interface{})
	if !ok {
		return nil
	}
	if !mapHasOAuth2SubBlock(m) {
		return nil
	}
	out := &OAuth2{}
	toStructIfMap(m, out)
	return out
}

// mapHasOAuth2SubBlock reports whether a raw scheme map carries a
// OAS-native oauth2 sub-block. Used by the map-probe disambiguator at
// JSON round-trip time to distinguish the OAS-native scheme from a
// legacy *OAuth map with no sub-blocks. Extend oauth2SubBlockKeys
// when adding a sub-block — forgetting silently drops the typed view.
func mapHasOAuth2SubBlock(m map[string]interface{}) bool {
	for _, key := range oauth2SubBlockKeys {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

// oauth2SubBlockKeys lists the JSON keys that mark a raw scheme map
// as a OAS-native oauth2 scheme.
var oauth2SubBlockKeys = []string{
	"scopeCheck",
	"protectedResourceMetadata",
	"tokenExchange",
	// "introspection"             — TT-17187 (Story 10)
}

// fillOAuth2OASScheme ensures an OAS Components security-scheme entry
// exists for the named oauth2 scheme. An operator-authored component is
// left untouched; otherwise a minimal skeleton is synthesised to satisfy
// OAS validation (one flow; authorizationCode needs authorizationUrl +
// tokenUrl). Relative placeholder paths avoid claiming an unrelated host.
func (s *OAS) fillOAuth2OASScheme(name string, _ *OAuth2) {
	if s.Components == nil {
		s.Components = &openapi3.Components{}
	}
	if s.Components.SecuritySchemes == nil {
		s.Components.SecuritySchemes = make(openapi3.SecuritySchemes)
	}

	if ref, ok := s.Components.SecuritySchemes[name]; ok && ref != nil && ref.Value != nil {
		return
	}

	s.Components.SecuritySchemes[name] = &openapi3.SecuritySchemeRef{
		Value: &openapi3.SecurityScheme{
			Type: typeOAuth2,
			Flows: &openapi3.OAuthFlows{
				AuthorizationCode: &openapi3.OAuthFlow{
					AuthorizationURL: "/oauth/authorize",
					TokenURL:         "/oauth/token",
					Scopes:           map[string]string{},
				},
			},
		},
	}
}

// GetTykOAuth2Config returns the typed *OAuth2 configuration for the
// named security scheme, or nil when the scheme is not configured under
// x-tyk-api-gateway as an OAS-native OAuth2 scheme.
//
// When the scheme entry is still a raw map (post-JSON round-trip and
// pre-fill), this method materialises the typed view via the same
// map-probe used by fillOAuth2 and caches the typed value back into
// the map so subsequent calls are O(1).
func (s *OAS) GetTykOAuth2Config(name string) *OAuth2 {
	tykAuth := s.getTykAuthentication()
	if tykAuth == nil || tykAuth.SecuritySchemes == nil {
		return nil
	}
	scheme, ok := tykAuth.SecuritySchemes[name]
	if !ok {
		return nil
	}
	oauth2 := asOAuth2Scheme(scheme)
	if oauth2 == nil {
		return nil
	}
	if _, alreadyTyped := scheme.(*OAuth2); !alreadyTyped {
		tykAuth.SecuritySchemes[name] = oauth2
	}
	return oauth2
}

// FindIDJAGProvider returns the first token exchange provider that uses the
// id-jag grant, with its scheme, whether or not the scheme is switched on. It
// leaves the schemes untyped, so it is safe to call before Initialize.
func (s *OAS) FindIDJAGProvider() (scheme, provider string, found bool) {
	tykAuth := s.getTykAuthentication()
	if tykAuth == nil {
		return "", "", false
	}
	for _, name := range slices.Sorted(maps.Keys(tykAuth.SecuritySchemes)) {
		oauth2 := asOAuth2Scheme(tykAuth.SecuritySchemes[name])
		if oauth2 == nil || oauth2.TokenExchange == nil {
			continue
		}
		for i := range oauth2.TokenExchange.Providers {
			if p := &oauth2.TokenExchange.Providers[i]; p.IsIDJAG() {
				return name, p.Name, true
			}
		}
	}
	return "", "", false
}

// IsOAuth2Scheme reports whether the named security scheme is a Tyk
// OAS-native OAuth2 scheme.
func (s *OAS) IsOAuth2Scheme(name string) bool {
	return s.GetTykOAuth2Config(name) != nil
}

// collectOAuth2SchemeNames returns the set of configured OAuth2
// security-scheme names (in the new-style oauth2-block sense).
func (s *OAS) collectOAuth2SchemeNames() map[string]struct{} {
	names := map[string]struct{}{}
	tykAuth := s.getTykAuthentication()
	if tykAuth == nil || tykAuth.SecuritySchemes == nil {
		return names
	}
	for name, scheme := range tykAuth.SecuritySchemes {
		if asOAuth2Scheme(scheme) != nil {
			names[name] = struct{}{}
		}
	}
	return names
}

// DeriveOAuth2Scopes returns the set of scopes declared across the OAS
// document's `security:` arrays for every configured oauth2 scheme:
// the root-level `security:`, each path operation's `security:`, and
// every MCP primitive's `security:` (tools, resources, prompts).
// Entries referencing non-oauth2 schemes are ignored. The result is a
// set; callers needing a stable order use SortedOAuth2Scopes.
func (s *OAS) DeriveOAuth2Scopes() map[string]struct{} {
	scopes := map[string]struct{}{}
	oauth2Names := s.collectOAuth2SchemeNames()
	if len(oauth2Names) == 0 {
		return scopes
	}

	addOAuth2Scopes(scopes, s.Security, oauth2Names)
	s.addOAuth2ScopesFromPaths(scopes, oauth2Names)
	s.addOAuth2ScopesFromMCPPrimitives(scopes, oauth2Names)

	return scopes
}

// addOAuth2Scopes records every non-empty scope that reqs attaches to a
// recognised oauth2 scheme into scopes.
func addOAuth2Scopes(scopes map[string]struct{}, reqs openapi3.SecurityRequirements, oauth2Names map[string]struct{}) {
	for _, req := range reqs {
		for schemeName, scopeList := range req {
			if _, ok := oauth2Names[schemeName]; !ok {
				continue
			}
			addNonEmptyScopes(scopes, scopeList)
		}
	}
}

// addNonEmptyScopes records each non-empty entry of list into scopes.
func addNonEmptyScopes(scopes map[string]struct{}, list []string) {
	for _, sc := range list {
		if sc != "" {
			scopes[sc] = struct{}{}
		}
	}
}

// addOAuth2ScopesFromPaths collects oauth2 scopes from every path
// operation's `security:` requirement.
func (s *OAS) addOAuth2ScopesFromPaths(scopes map[string]struct{}, oauth2Names map[string]struct{}) {
	if s.Paths == nil {
		return
	}
	for _, pathItem := range s.Paths.Map() {
		if pathItem == nil {
			continue
		}
		for _, op := range pathItem.Operations() {
			if op != nil && op.Security != nil {
				addOAuth2Scopes(scopes, *op.Security, oauth2Names)
			}
		}
	}
}

// addOAuth2ScopesFromMCPPrimitives collects oauth2 scopes from every MCP
// primitive's `security:` requirement (tools, resources, prompts).
func (s *OAS) addOAuth2ScopesFromMCPPrimitives(scopes map[string]struct{}, oauth2Names map[string]struct{}) {
	mw := s.GetTykMiddleware()
	if mw == nil {
		return
	}
	for _, prims := range []MCPPrimitives{mw.McpTools, mw.McpResources, mw.McpPrompts} {
		for _, prim := range prims {
			if prim != nil {
				addOAuth2Scopes(scopes, prim.Security, oauth2Names)
			}
		}
	}
}

// SortedOAuth2Scopes returns DeriveOAuth2Scopes as a sorted, stable
// list. Used to populate read-only "scopes this API advertises"
// previews and the OAS Components security-scheme scope vocabulary.
func (s *OAS) SortedOAuth2Scopes() []string {
	set := s.DeriveOAuth2Scopes()
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// OAuth2PRMScopesSupported returns the sorted `scopes_supported` list
// for the named oauth2 scheme: the operator-authored `flows.<flow>.scopes`
// catalog, unioned (unless AutoDeriveScopes is false) with every scope
// referenced by a `security:` array — see DeriveOAuth2Scopes. Read-only.
// Returns nil when the scheme has no PRM block or resolves to no scopes.
func (s *OAS) OAuth2PRMScopesSupported(schemeName string) []string {
	cfg := s.GetTykOAuth2Config(schemeName)
	if cfg == nil || cfg.ProtectedResourceMetadata == nil {
		return nil
	}
	prm := cfg.ProtectedResourceMetadata

	set := map[string]struct{}{}
	add := func(sc string) {
		if sc != "" {
			set[sc] = struct{}{}
		}
	}

	for sc := range s.oauth2SchemeCatalogScopes(schemeName) {
		add(sc)
	}
	if prm.IsAutoDeriveScopes() {
		for sc := range s.DeriveOAuth2Scopes() {
			add(sc)
		}
	}

	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for sc := range set {
		out = append(out, sc)
	}
	sort.Strings(out)
	return out
}

// oauth2SchemeCatalogScopes returns the scope names declared in the OAS
// security scheme's flow `scopes` maps — the operator-authored
// supported-scopes catalog. Scopes from every configured flow are
// unioned. Returns an empty set when the scheme has no OAS component.
func (s *OAS) oauth2SchemeCatalogScopes(name string) map[string]struct{} {
	out := map[string]struct{}{}
	if s.Components == nil || s.Components.SecuritySchemes == nil {
		return out
	}
	ref, ok := s.Components.SecuritySchemes[name]
	if !ok || ref == nil || ref.Value == nil || ref.Value.Flows == nil {
		return out
	}
	for _, flow := range []*openapi3.OAuthFlow{
		ref.Value.Flows.Implicit,
		ref.Value.Flows.Password,
		ref.Value.Flows.ClientCredentials,
		ref.Value.Flows.AuthorizationCode,
	} {
		if flow == nil {
			continue
		}
		for scope := range flow.Scopes {
			if scope != "" {
				out[scope] = struct{}{}
			}
		}
	}
	return out
}
