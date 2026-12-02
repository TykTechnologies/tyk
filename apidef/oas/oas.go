package oas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/samber/lo"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	internalhttputil "github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/oasutil"
	"github.com/TykTechnologies/tyk/internal/reflect"

	"github.com/getkin/kin-openapi/openapi3"
)

const (
	// ExtensionTykAPIGateway is the OAS schema key for the Tyk extension.
	ExtensionTykAPIGateway = "x-tyk-api-gateway"

	// ExtensionTykStreaming is the OAS schema key for the Tyk Streams extension.
	ExtensionTykStreaming = "x-tyk-streaming"

	// ExtensionTykMCPServer is the OAS schema key for REST-as-MCP proxy tool-view configuration.
	ExtensionTykMCPServer = "x-tyk-mcp-server"

	// ExtensionTykMCPAggregator is the OAS schema key for MCP aggregator configuration.
	ExtensionTykMCPAggregator = "x-tyk-mcp-aggregator"

	// Main holds the default version value (empty).
	Main = ""

	// DefaultOpenAPI is the default open API version which is set to migrated APIs.
	DefaultOpenAPI = "3.0.6"
)

// OAS holds the upstream OAS definition as well as adds functionality like custom JSON marshalling.
type OAS struct {
	openapi3.T
}

// MarshalJSON implements json.Marshaller.
func (s *OAS) MarshalJSON() ([]byte, error) {
	if ShouldOmit(s.ExternalDocs) { // for sql case
		s.ExternalDocs = nil
	}

	if s.Info != nil && ShouldOmit(s.Info.License) { // for sql case
		s.Info.License = nil
	}

	// when OAS object is unmarshalled, the extension values are marshalled as plain []byte by kin/openapi
	// this causes json marshaller to base64 encode the values - https://pkg.go.dev/encoding/json#Marshal.
	// this block converts the extensions to json.RawMessage so that it's correctly marshalled.
	for k := range s.Extensions {
		if k == ExtensionTykAPIGateway {
			continue
		}

		if byteV, ok := s.Extensions[k].([]byte); ok {
			s.Extensions[k] = json.RawMessage(byteV)
		}
	}

	type Alias OAS

	// to prevent infinite recursion
	return json.Marshal(&struct {
		*Alias
	}{
		Alias: (*Alias)(s),
	})
}

// Fill fills *OAS definition from apidef.APIDefinition.
//
// This is the ordinary fill cycle, the one that runs whenever an OAS API is
// loaded or saved. It converts paths exactly as Tyk always has, quirks included,
// because customers route on the behaviour those quirks produce. Do not move it
// onto the normalizing mapper: migration is the only place a changed conversion
// belongs, and it has fillForMigration.
func (s *OAS) Fill(api apidef.APIDefinition) {
	s.fill(api, s.ordinaryPathMapper())
}

// fillForMigration fills *OAS definition from apidef.APIDefinition as part of a
// Classic-to-OAS migration.
//
// Unlike Fill it normalizes paths, so that two Classic endpoints differing only
// by their regex keep placeholder names of their own rather than one silently
// overwriting the other. It reports every endpoint it could not convert instead
// of logging and carrying on, since not every Classic API can be migrated and
// the user asking for the migration is the one who needs to know.
func (s *OAS) fillForMigration(api apidef.APIDefinition) error {
	mapper, err := newNormalizingPathMapper(s.ensurePaths())
	if err != nil {
		return err
	}

	s.fill(api, mapper)

	return mapper.err()
}

// fill is the body both entry points share. The mapper decides how Classic
// paths become OAS paths, and is the only difference between them.
func (s *OAS) fill(api apidef.APIDefinition, mapper pathMapper) {
	xTykAPIGateway := s.GetTykExtension()
	if xTykAPIGateway == nil {
		xTykAPIGateway = &XTykAPIGateway{}
		s.SetTykExtension(xTykAPIGateway)
	}

	xTykAPIGateway.Fill(api)
	s.fillPathsAndOperations(api.VersionData.Versions[Main].ExtendedPaths, mapper)
	s.fillSecurity(api)

	if ShouldOmit(xTykAPIGateway) {
		delete(s.Extensions, ExtensionTykAPIGateway)
	}

	if ShouldOmit(s.Extensions) {
		s.Extensions = nil
	}

	// set external docs to nil if populated with default values
	if ShouldOmit(s.ExternalDocs) {
		s.ExternalDocs = nil
	}
}

// ExtractTo extracts *OAS into *apidef.APIDefinition.
func (s *OAS) ExtractTo(api *apidef.APIDefinition) {
	if s.GetTykExtension() == nil {
		s.SetTykExtension(&XTykAPIGateway{})
		defer func() {
			delete(s.Extensions, ExtensionTykAPIGateway)
		}()
	}

	s.GetTykExtension().ExtractTo(api)

	s.extractSecurityTo(api)

	vInfo := api.VersionData.Versions[Main]
	vInfo.UseExtendedPaths = true
	s.extractPathsAndOperations(&vInfo.ExtendedPaths)
	api.VersionData.Versions[Main] = vInfo
}

func (s *OAS) SetTykStreamingExtension(xTykStreaming *XTykStreaming) {
	if s.Extensions == nil {
		s.Extensions = make(map[string]interface{})
	}

	s.Extensions[ExtensionTykStreaming] = xTykStreaming
}

func (s *OAS) GetTykStreamingExtension() *XTykStreaming {
	if s.Extensions == nil {
		return nil
	}

	if ext := s.Extensions[ExtensionTykStreaming]; ext != nil {
		rawTykStreaming, ok := ext.(json.RawMessage)
		if ok {
			var xTykStreaming XTykStreaming
			_ = json.Unmarshal(rawTykStreaming, &xTykStreaming)
			s.Extensions[ExtensionTykStreaming] = &xTykStreaming
			return &xTykStreaming
		}

		mapTykAPIGateway, ok := ext.(map[string]interface{})
		if ok {
			var xTykStreaming XTykStreaming
			dbByte, _ := json.Marshal(mapTykAPIGateway)
			_ = json.Unmarshal(dbByte, &xTykStreaming)
			s.Extensions[ExtensionTykStreaming] = &xTykStreaming
			return &xTykStreaming
		}

		return ext.(*XTykStreaming)
	}

	return nil
}

func (s *OAS) RemoveTykStreamingExtension() {
	if s.Extensions == nil {
		return
	}

	delete(s.Extensions, ExtensionTykStreaming)
}

// SetTykExtension populates our OAS schema extension inside *OAS.
func (s *OAS) SetTykExtension(xTykAPIGateway *XTykAPIGateway) {
	if s.Extensions == nil {
		s.Extensions = make(map[string]interface{})
	}

	s.Extensions[ExtensionTykAPIGateway] = xTykAPIGateway
}

// GetTykExtension returns our OAS schema extension from inside *OAS.
func (s *OAS) GetTykExtension() *XTykAPIGateway {
	if s.Extensions == nil {
		return nil
	}

	if ext := s.Extensions[ExtensionTykAPIGateway]; ext != nil {
		rawTykAPIGateway, ok := ext.(json.RawMessage)
		if ok {
			var xTykAPIGateway XTykAPIGateway
			_ = json.Unmarshal(rawTykAPIGateway, &xTykAPIGateway)
			s.Extensions[ExtensionTykAPIGateway] = &xTykAPIGateway
			return &xTykAPIGateway
		}

		mapTykAPIGateway, ok := ext.(map[string]interface{})
		if ok {
			var xTykAPIGateway XTykAPIGateway
			dbByte, _ := json.Marshal(mapTykAPIGateway)
			_ = json.Unmarshal(dbByte, &xTykAPIGateway)
			s.Extensions[ExtensionTykAPIGateway] = &xTykAPIGateway
			return &xTykAPIGateway
		}

		return ext.(*XTykAPIGateway)
	}

	return nil
}

// RemoveTykExtension clears the Tyk extensions from *OAS.
func (s *OAS) RemoveTykExtension() {
	if s.Extensions == nil {
		return
	}

	delete(s.Extensions, ExtensionTykAPIGateway)
}

// Clone creates a deep copy of the OAS object and returns a new instance.
func (s *OAS) Clone() (*OAS, error) {
	return reflect.Clone(s), nil
}

// Initialize eagerly parses and caches all security schemes and extensions.
// This should be called once when an API definition is loaded to prevent
// race conditions caused by lazy-initialization during request processing.
// The issue is that functions like getTykJWTAuth, getTykBasicAuth, etc. perform
// lazy initialization by converting map[string]interface{} to typed structs and
// caching the result. When multiple goroutines do this concurrently, it causes
// "concurrent map writes" panic.
func (s *OAS) Initialize() {
	// First, ensure the main Tyk extensions are parsed and cached.
	// These functions convert raw JSON to typed structs and cache them.
	s.GetTykExtension()
	s.GetTykStreamingExtension()
	s.GetTykMCPServerExtension()
	s.GetTykMCPAggregatorExtension()

	if s.Components == nil || s.Components.SecuritySchemes == nil {
		return
	}

	// Iterate through all defined security schemes and trigger their caching.
	// This converts map[string]interface{} entries to their proper typed structs.
	for name, schemeRef := range s.Components.SecuritySchemes {
		if schemeRef == nil || schemeRef.Value == nil {
			continue
		}

		v := schemeRef.Value
		switch v.Type {
		case typeHTTP:
			switch v.Scheme {
			case schemeBasic:
				s.getTykBasicAuth(name)
			case schemeBearer:
				if v.BearerFormat == bearerFormatJWT {
					s.getTykJWTAuth(name)
				} else {
					// A bearer token that isn't a JWT is treated as a standard auth token.
					s.getTykTokenAuth(name)
				}
			}
		case typeAPIKey:
			s.getTykTokenAuth(name)
		case typeOAuth2:
			// The OAS-side type discriminator `oauth2` is shared by three
			// Tyk-side schemes: legacy `*OAuth` (Tyk's own OAuth2 server),
			// `*ExternalOAuth` (introspection / providers), and the new
			// `*OAuth2` (this scheme). Disambiguate by inspecting the
			// Tyk-extension shape, in priority order:
			//   1) If already typed, use it directly.
			//   2) If the map carries a new oauth2 sub-block (e.g.
			//      scopeCheck), bind to *OAuth2 — without this branch
			//      the legacy fallback would convert the new scheme's
			//      map into a *OAuth and silently drop the sub-block.
			//   3) Else if it has providers[] like ExternalOAuth, bind there.
			//   4) Otherwise treat as legacy *OAuth.
			securityScheme := s.getTykSecurityScheme(name)
			if securityScheme == nil {
				continue
			}

			if oauth2 := asOAuth2Scheme(securityScheme); oauth2 != nil {
				s.getTykSecuritySchemes()[name] = oauth2
				continue
			}

			externalOAuth := &ExternalOAuth{}
			if _, ok := securityScheme.(*ExternalOAuth); ok {
				s.getTykExternalOAuthAuth(name)
			} else if toStructIfMap(securityScheme, externalOAuth) && len(externalOAuth.Providers) > 0 {
				s.getTykExternalOAuthAuth(name)
			} else {
				s.getTykOAuthAuth(name)
			}
		}
	}
}

func (s *OAS) getTykAuthentication() (authentication *Authentication) {
	if s.GetTykExtension() != nil {
		authentication = s.GetTykExtension().Server.Authentication
	}

	return
}

func (s *OAS) getTykTokenAuth(name string) (token *Token) {
	securityScheme := s.getTykSecurityScheme(name)
	if securityScheme == nil {
		return
	}

	token = &Token{}
	if tokenVal, ok := securityScheme.(*Token); ok {
		token = tokenVal
	} else {
		// Security scheme is stored as map[string]interface{}, convert it to Token struct
		if toStructIfMap(securityScheme, token) {
			// Cache the converted struct for future use
			s.getTykSecuritySchemes()[name] = token
		}
	}

	return
}

func (s *OAS) getTykJWTAuth(name string) (jwt *JWT) {
	securityScheme := s.getTykSecurityScheme(name)
	if securityScheme == nil {
		return
	}

	jwt = &JWT{}
	if jwtVal, ok := securityScheme.(*JWT); ok {
		jwt = jwtVal
	} else {
		// Security scheme is stored as map[string]interface{}, convert it to JWT struct
		if toStructIfMap(securityScheme, jwt) {
			// Cache the converted struct for future use
			s.getTykSecuritySchemes()[name] = jwt
		}
	}

	return
}

// getTykBasicAuth retrieves the Basic auth configuration from Tyk extension.
// It handles both typed (*Basic) and untyped (map[string]interface{}) security schemes.
// When an untyped scheme is found, it converts it to *Basic and caches the result.
func (s *OAS) getTykBasicAuth(name string) (basic *Basic) {
	securityScheme := s.getTykSecurityScheme(name)
	if securityScheme == nil {
		return
	}

	basic = &Basic{}
	if basicVal, ok := securityScheme.(*Basic); ok {
		basic = basicVal
	} else {
		// Security scheme is stored as map[string]interface{}, convert it to Basic struct
		if toStructIfMap(securityScheme, basic) {
			// Cache the converted struct for future use
			s.getTykSecuritySchemes()[name] = basic
		}
	}

	return
}

func (s *OAS) getTykOAuthAuth(name string) (oauth *OAuth) {
	securityScheme := s.getTykSecurityScheme(name)
	if securityScheme == nil {
		return
	}

	oauth = &OAuth{}
	if oauthVal, ok := securityScheme.(*OAuth); ok {
		oauth = oauthVal
	} else {
		// Security scheme is stored as map[string]interface{}, convert it to OAuth struct
		if toStructIfMap(securityScheme, oauth) {
			// Cache the converted struct for future use
			s.getTykSecuritySchemes()[name] = oauth
		}
	}

	return
}

func (s *OAS) getTykExternalOAuthAuth(name string) (externalOAuth *ExternalOAuth) {
	securityScheme := s.getTykSecurityScheme(name)
	if securityScheme == nil {
		return
	}

	externalOAuth = &ExternalOAuth{}
	if oauthVal, ok := securityScheme.(*ExternalOAuth); ok {
		externalOAuth = oauthVal
	} else {
		// Security scheme is stored as map[string]interface{}, convert it to ExternalOAuth struct
		if toStructIfMap(securityScheme, externalOAuth) {
			// Cache the converted struct for future use
			s.getTykSecuritySchemes()[name] = externalOAuth
		}
	}

	return
}

func (s *OAS) getTykSecuritySchemes() (securitySchemes SecuritySchemes) {
	if s.getTykAuthentication() != nil {
		securitySchemes = s.getTykAuthentication().SecuritySchemes
	}

	return
}

func (s *OAS) getTykSecurityScheme(name string) interface{} {
	securitySchemes := s.getTykSecuritySchemes()
	if securitySchemes == nil {
		return nil
	}

	return securitySchemes[name]
}

// GetTykMiddleware returns middleware section from XTykAPIGateway.
func (s *OAS) GetTykMiddleware() (middleware *Middleware) {
	if extension := s.GetTykExtension(); extension != nil {
		middleware = extension.Middleware
	}

	return
}

func (s *OAS) getTykOperations() (operations Operations) {
	if s.GetTykMiddleware() != nil {
		operations = s.GetTykMiddleware().Operations
	}

	return
}

// RemoveServer removes the server from the server list if it's already present.
// It accepts regex-based server URLs, such as https://{subdomain:[a-z]+}.example.com/{version}
func (s *OAS) RemoveServer(serverUrl string) error {
	if len(serverUrl) == 0 {
		return nil
	}

	parsed, err := oasutil.ParseServerUrl(serverUrl)

	if err != nil {
		return err
	}

	s.Servers = lo.Filter(s.Servers, func(server *openapi3.Server, _ int) bool {
		return server.URL != parsed.UrlNormalized
	})

	return nil
}

// AddServers adds a server into the servers definition if not already present.
func (s *OAS) AddServers(apiURLs ...string) error {
	apiURLSet := make(map[string]struct{})
	var newServers openapi3.Servers

	for _, apiURL := range apiURLs {
		serverUrl, err := oasutil.ParseServerUrl(apiURL)

		if err != nil {
			return err
		}

		newServers = append(newServers, &openapi3.Server{
			URL:       serverUrl.UrlNormalized,
			Variables: serverUrl.Variables,
		})

		apiURLSet[apiURL] = struct{}{}
	}

	if len(newServers) == 0 {
		return nil
	}

	if len(s.Servers) == 0 {
		s.Servers = newServers
		return nil
	}

	// check if apiURL already exists in servers object
	for i := 0; i < len(s.Servers); i++ {
		if _, ok := apiURLSet[s.Servers[i].URL]; ok {
			continue
		}

		newServers = append(newServers, s.Servers[i])
	}

	s.Servers = newServers
	return nil
}

// UpdateServers sets or updates the first servers URL if it matches oldAPIURL.
func (s *OAS) UpdateServers(apiURL, oldAPIURL string) {
	apiURLContainsNamedRegex := strings.Contains(apiURL, "{") && strings.Contains(apiURL, "}")
	serverAddedByTyk := len(s.Servers) > 0 && s.Servers[0].URL == oldAPIURL

	if apiURLContainsNamedRegex && serverAddedByTyk {
		s.Servers = s.Servers[1:]
		return
	}

	if serverAddedByTyk {
		s.Servers[0].URL = apiURL
	}

	if len(s.Servers) == 0 {
		s.Servers = openapi3.Servers{
			{
				URL: apiURL,
			},
		}
		return
	}
}

// ReplaceServers replaces OAS servers entry having oldAPIURLs with new apiURLs .
func (s *OAS) ReplaceServers(apiURLs, oldAPIURLs []string) {
	if len(s.Servers) == 0 && len(apiURLs) == 1 {
		s.Servers = openapi3.Servers{
			{
				URL: apiURLs[0],
			},
		}
		return
	}

	oldAPIURLSet := make(map[string]struct{})
	for _, apiURL := range oldAPIURLs {
		oldAPIURLSet[apiURL] = struct{}{}
	}

	newServers := openapi3.Servers{}
	for _, apiURL := range apiURLs {
		newServers = append(newServers, &openapi3.Server{URL: apiURL})
	}

	userAddedServers := openapi3.Servers{}
	for _, server := range s.Servers {
		if _, ok := oldAPIURLSet[server.URL]; ok {
			continue
		}
		userAddedServers = append(userAddedServers, server)
	}

	s.Servers = append(newServers, userAddedServers...)
}

// Validate validates OAS document by calling openapi3.T.Validate() function.
// For OAS 3.1+ documents, JSON Schema 2020-12 validation is automatically enabled.
// In addition, it validates Security Requirement section and its requirements by
// calling OAS.validateSecurity() function.
func (s *OAS) Validate(ctx context.Context, opts ...openapi3.ValidationOption) error {
	validationOpts := opts
	if s.T.IsOpenAPI3_1() {
		// Create new slice to avoid modifying caller's slice
		validationOpts = make([]openapi3.ValidationOption, len(opts)+1)
		copy(validationOpts, opts)
		validationOpts[len(opts)] = openapi3.EnableJSONSchema2020Validation()
	}

	validationErr := s.T.Validate(ctx, validationOpts...)
	securityErr := s.validateSecurity()
	compliantModeErr := s.validateCompliantModeAuthentication()
	prmErr := s.validatePRM()
	mcpServerErr := s.validateMCPServerExtensionPlacement(false)
	mcpAggregatorErr := s.validateMCPAggregatorExtension(false)
	mcpOriginErr := s.validateMCPOrigins(false)
	oauth2Err := s.ValidateOAuth2Schemes()

	return errors.Join(validationErr, securityErr, compliantModeErr, prmErr, mcpServerErr, mcpAggregatorErr, mcpOriginErr, oauth2Err)
}

// Normalize converts the OAS api to a normalized state.
// it does this by fixing backwards compatibility issues
// and copying fields values necessary to work
// any logic to ensure the Tyk oas API is backwards compatible with previous versions of the gateway
// should be placed in here.
func (s *OAS) Normalize() {
	// copy the values of the new JWT validation
	jwtConfiguration := s.GetJWTConfiguration()
	if jwtConfiguration != nil {
		jwtConfiguration.Normalize()
	}
}

// validateSecurity verifies that existing Security Requirement Objects has Security Schemes declared in the Security
// Schemes under the Components Object. This function closes gap in validation provided by OAS.Validate func.
func (s *OAS) validateSecurity() error {
	if len(s.Security) == 0 {
		return nil
	}

	if s.Components == nil || s.Components.SecuritySchemes == nil || len(s.Components.SecuritySchemes) == 0 {
		return errors.New("No components or security schemes present in OAS")
	}

	for _, requirement := range s.Security {
		for key := range requirement {
			if _, ok := s.Components.SecuritySchemes[key]; !ok {
				errorMsg := fmt.Sprintf("Missing required Security Scheme '%s' in Components.SecuritySchemes. "+
					"For more information please visit https://swagger.io/specification/#security-requirement-object",
					key)
				return errors.New(errorMsg)
			}
		}
	}

	return nil
}

// validateCompliantModeAuthentication validates that all enabled auth methods in compliant mode
// are properly configured in security requirements (either OAS security or vendor extension security).
// This validation only runs when securityProcessingMode is set to "compliant".
func (s *OAS) validateCompliantModeAuthentication() error {
	tykAuth := s.getTykAuthentication()
	if tykAuth == nil {
		return nil
	}

	// Only validate in compliant mode
	if tykAuth.SecurityProcessingMode != SecurityProcessingModeCompliant {
		return nil
	}

	// Collect all security requirement names from both OAS and vendor extension
	configuredAuthMethods := make(map[string]bool)

	// Add OAS security requirements
	for _, requirement := range s.T.Security {
		for schemeName := range requirement {
			configuredAuthMethods[schemeName] = true
		}
	}

	// Add vendor extension security requirements
	if tykAuth.Security != nil {
		for _, requirement := range tykAuth.Security {
			for _, schemeName := range requirement {
				configuredAuthMethods[schemeName] = true
			}
		}
	}

	// Check each enabled auth method
	var misconfiguredMethods []string

	// Check top-level auth method fields (HMAC, OIDC, Custom)
	if tykAuth.HMAC != nil && tykAuth.HMAC.Enabled {
		if !configuredAuthMethods["hmac"] {
			misconfiguredMethods = append(misconfiguredMethods, "hmac")
		}
	}

	if tykAuth.OIDC != nil && tykAuth.OIDC.Enabled {
		if !configuredAuthMethods["oidc"] {
			misconfiguredMethods = append(misconfiguredMethods, "oidc")
		}
	}

	if tykAuth.Custom != nil && tykAuth.Custom.Enabled {
		if !configuredAuthMethods["custom"] {
			misconfiguredMethods = append(misconfiguredMethods, "custom")
		}
	}

	// Check auth methods in SecuritySchemes
	if len(tykAuth.SecuritySchemes) > 0 {
		for schemeName, scheme := range tykAuth.SecuritySchemes {
			// Check if this auth method is enabled
			enabled := false

			// Type-specific enabled checks
			switch v := scheme.(type) {
			case *Token:
				if v.Enabled != nil && *v.Enabled {
					enabled = true
				}
			case *JWT:
				if v.Enabled {
					enabled = true
				}
			case *Basic:
				if v.Enabled {
					enabled = true
				}
			case *OAuth:
				if v.Enabled {
					enabled = true
				}
			case *HMAC:
				if v.Enabled {
					enabled = true
				}
			case *OIDC:
				if v.Enabled {
					enabled = true
				}
			case *CustomPluginAuthentication:
				if v.Enabled {
					enabled = true
				}
			case map[string]interface{}:
				// Handle untyped schemes
				if enabledVal, ok := v["enabled"]; ok {
					if enabledBool, ok := enabledVal.(bool); ok && enabledBool {
						enabled = true
					}
				}
			}

			// If enabled but not in any security requirement, add to misconfigured list
			if enabled && !configuredAuthMethods[schemeName] {
				misconfiguredMethods = append(misconfiguredMethods, schemeName)
			}
		}
	}

	// Return error if any misconfigured methods found
	if len(misconfiguredMethods) > 0 {
		methodList := strings.Join(misconfiguredMethods, " and ")
		var authWord string
		if len(misconfiguredMethods) == 1 {
			authWord = "auth"
		} else {
			authWord = "auth methods"
		}
		return fmt.Errorf("invalid multi-auth configuration: %s %s enabled but not configured in a security requirement", methodList, authWord)
	}

	return nil
}

// validatePRM validates the Protected Resource Metadata configuration.
// For non-MCP validation, resource is required when PRM is enabled (the
// MCP-aware path is handled by ValidateForMCP).
func (s *OAS) validatePRM() error {
	tykAuth := s.getTykAuthentication()
	if tykAuth == nil {
		return nil
	}

	return tykAuth.ProtectedResourceMetadata.Validate(false)
}

// ValidateForMCP runs the same validation chain as Validate but treats
// the document as an MCP API for PRM purposes. Use this from MCP-specific
// admin endpoints (e.g. POST /tyk/mcps) where the empty-mode +
// no-resource shape resolves to mirror, not static-with-missing-resource.
func (s *OAS) ValidateForMCP(ctx context.Context, opts ...openapi3.ValidationOption) error {
	validationOpts := opts
	if s.T.IsOpenAPI3_1() {
		validationOpts = make([]openapi3.ValidationOption, len(opts)+1)
		copy(validationOpts, opts)
		validationOpts[len(opts)] = openapi3.EnableJSONSchema2020Validation()
	}

	validationErr := s.T.Validate(ctx, validationOpts...)
	securityErr := s.validateSecurity()
	compliantModeErr := s.validateCompliantModeAuthentication()
	oauth2Err := s.ValidateOAuth2Schemes()

	var prmErr error
	if tykAuth := s.getTykAuthentication(); tykAuth != nil {
		prmErr = tykAuth.ProtectedResourceMetadata.Validate(true)
	}
	mcpServerErr := s.validateMCPServerExtensionPlacement(true)
	mcpAggregatorErr := s.validateMCPAggregatorExtension(true)
	mcpOriginErr := s.validateMCPOrigins(true)

	return errors.Join(validationErr, securityErr, compliantModeErr, prmErr, mcpServerErr, mcpAggregatorErr, mcpOriginErr, oauth2Err)
}

func (s *OAS) validateMCPOrigins(isMCP bool) error {
	ext := s.GetTykExtension()
	if ext == nil || ext.Server.MCP == nil {
		return nil
	}
	if !isMCP {
		return errors.New("server.mcp is valid only for MCP APIs")
	}
	if _, err := internalhttputil.CanonicalOrigins(ext.Server.MCP.TrustedOrigins); err != nil {
		return err
	}
	if ext.Server.MCP.OAuthBroker == nil {
		return nil
	}
	broker := ext.Server.MCP.OAuthBroker
	return (&apidef.MCPOAuthBrokerConfig{
		Enabled:                broker.Enabled,
		PublicOrigin:           broker.PublicOrigin,
		PublicResource:         broker.PublicResource,
		UpstreamResource:       broker.UpstreamResource,
		TrustedEndpointOrigins: append([]string(nil), broker.TrustedEndpointOrigins...),
		AllowInsecureLoopback:  broker.AllowInsecureLoopback,
	}).Validate(ext.Server.ListenPath.Value)
}

// APIDef holds both OAS and Classic forms of an API definition.
type APIDef struct {
	// OAS contains the OAS API definition.
	OAS *OAS
	// Classic contains the Classic API definition.
	Classic *apidef.APIDefinition
}

// MigrateAndFillOAS migrates classic APIs to OAS-compatible forms. Then, it fills an OAS with it. To be able to make it
// a valid OAS, it adds some required fields. It returns base API and its versions if any.
func MigrateAndFillOAS(api *apidef.APIDefinition) (APIDef, []APIDef, error) {
	baseAPIDef := APIDef{Classic: api}

	versions, err := api.Migrate()
	if err != nil {
		return baseAPIDef, nil, err
	}

	baseAPIDef.OAS, err = NewOASFromClassicAPIDefinition(api)
	if err != nil {
		return baseAPIDef, nil, fmt.Errorf("base API %s migrated OAS is not valid: %w", api.Name, err)
	}

	versionAPIDefs := make([]APIDef, len(versions))
	for i := 0; i < len(versions); i++ {
		versionOAS, err := NewOASFromClassicAPIDefinition(&versions[i])
		if err != nil {
			return baseAPIDef, nil, fmt.Errorf("version API %s migrated OAS is not valid: %w", versions[i].Name, err)
		}
		versionAPIDefs[i] = APIDef{versionOAS, &versions[i]}
	}

	return baseAPIDef, versionAPIDefs, err
}

func NewOASFromClassicAPIDefinition(api *apidef.APIDefinition) (*OAS, error) {
	var oas OAS
	return FillOASFromClassicAPIDefinition(api, &oas)
}

func FillOASFromClassicAPIDefinition(api *apidef.APIDefinition, oas *OAS) (*OAS, error) {
	api.IsOAS = true

	// Migration is the one conversion that normalizes paths, and the one that
	// reports what it could not convert.
	if err := oas.fillForMigration(*api); err != nil {
		return nil, err
	}

	oas.setRequiredFields(api.Name, api.VersionName)
	clearClassicAPIForSomeFeatures(api)

	if err := oas.Validate(
		context.Background(),
		openapi3.DisableExamplesValidation(),
		openapi3.DisableSchemaDefaultsValidation(),
	); err != nil {
		return nil, err
	}

	b, err := oas.MarshalJSON()
	if err != nil {
		return nil, err
	}

	return oas, ValidateOASObject(b, oas.OpenAPI)
}

// setRequiredFields sets some required fields to make OAS object a valid one.
func (s *OAS) setRequiredFields(name string, versionName string) {
	s.OpenAPI = DefaultOpenAPI
	s.Info = &openapi3.Info{
		Title:   name,
		Version: versionName,
	}
}

// clearClassicAPIForSomeFeatures clears some features that will be OAS-only.
// For example, the new validate request will just be valid for OAS APIs so after migrating from classic API definition
// the existing feature should be cleared to prevent ValidateJSON middleware interference.
func clearClassicAPIForSomeFeatures(api *apidef.APIDefinition) {
	if len(api.VersionData.Versions) == 0 {
		return
	}

	// clear ValidateJSON after migration to OAS-only ValidateRequest
	vInfo := api.VersionData.Versions[Main]
	vInfo.ExtendedPaths.ValidateJSON = nil
	api.VersionData.Versions[Main] = vInfo
}

// GetValidationOptionsFromConfig retrieves validation options based on the configuration settings.
func GetValidationOptionsFromConfig(oasConfig config.OASConfig) []openapi3.ValidationOption {
	var opts []openapi3.ValidationOption

	if !oasConfig.ValidateSchemaDefaults {
		opts = append(opts, openapi3.DisableSchemaDefaultsValidation())
	}

	if !oasConfig.ValidateExamples {
		opts = append(opts, openapi3.DisableExamplesValidation())
	}

	return opts
}
