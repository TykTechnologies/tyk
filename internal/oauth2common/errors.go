package oauth2common

import (
	"encoding/json"
	"fmt"
)

// MisconfigError is raised when exchange is configured but the audience cannot be resolved.
type MisconfigError struct {
	Reason string
}

func (e *MisconfigError) Error() string { return e.Reason }

// NoMatchingProviderError is raised when no configured provider matches the inbound iss.
type NoMatchingProviderError struct {
	Iss string
}

func (e *NoMatchingProviderError) Error() string {
	if e.Iss == "" {
		return "no token-exchange provider configured for inbound token (missing iss claim)"
	}
	return fmt.Sprintf("no token-exchange provider configured for issuer %s", e.Iss)
}

// StepUpRequiredError is raised when a jwt-bearer exchange returns
// error=interaction_required instead of a token: the user must sign in again,
// which only the caller can act on. It is an expected control-flow event, not
// a failure: the gateway relays it to the caller as an HTTP 401 with a
// WWW-Authenticate insufficient_claims challenge, and it is never cached.
// Claims is the raw challenge from the IdP (a JSON string); AuthorizationURI
// is the authorize endpoint the caller completes the step-up against, when known.
type StepUpRequiredError struct {
	Claims           string
	AuthorizationURI string
}

func (e *StepUpRequiredError) Error() string {
	return "step_up_required: the IdP returned a claims challenge (interaction_required)"
}

// DecodeClaimsChallenge extracts the `claims` challenge and optional
// authorization_uri from an interaction_required error body.
func DecodeClaimsChallenge(body []byte) (claims, authorizationURI string) {
	var p struct {
		Claims           string `json:"claims"`
		AuthorizationURI string `json:"authorization_uri"`
	}
	_ = json.Unmarshal(body, &p)
	return p.Claims, p.AuthorizationURI
}

// ActorNotAuthorizedError is raised when actorToken.requireMayAct is set and
// the inbound subject token's may_act claim (RFC 8693 §4.4) does not authorize
// the configured actor. Rendered as HTTP 403 with no IdP call.
type ActorNotAuthorizedError struct {
	Reason string
}

func (e *ActorNotAuthorizedError) Error() string { return e.Reason }

// MissingActorTokenError is raised when actorToken.source=header is required
// but the configured header is absent. Rendered as HTTP 401 with an RFC 6750
// invalid_token Bearer challenge; no fallback to impersonation.
type MissingActorTokenError struct {
	Header string
}

func (e *MissingActorTokenError) Error() string {
	return fmt.Sprintf("missing actor token header %s", e.Header)
}

// ExchangeFailedError represents a non-2xx IdP token-endpoint response.
type ExchangeFailedError struct {
	Status      int
	IdpError    string
	Description string
}

func (e *ExchangeFailedError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("exchange_failed: idp_error=%s: %s", e.IdpError, e.Description)
	}
	return fmt.Sprintf("exchange_failed: idp_error=%s (status %d)", e.IdpError, e.Status)
}

// UnexpectedTokenTypeError is raised when the IdP answers a token exchange
// successfully but the token is not the requested access token: its
// issued_token_type is another type, or its token_type is N_A. The IdP did not
// fail, so it is not an idp_error: the gateway refused the token, which is
// never forwarded upstream or cached.
type UnexpectedTokenTypeError struct {
	Requested string
	// Issued is the response's issued_token_type ("" when absent).
	Issued string
	// TokenType is the response's token_type (e.g. Bearer, N_A).
	TokenType string
}

func (e *UnexpectedTokenTypeError) Error() string {
	if e.Issued == "" || e.Issued == e.Requested {
		return fmt.Sprintf("exchange response token_type %q is not usable as requested_token_type %q", e.TokenType, e.Requested)
	}
	return fmt.Sprintf("exchange response issued_token_type %q does not match requested_token_type %q", e.Issued, e.Requested)
}

// MaxIdPErrorBodyBytes caps the raw snippet captured from a non-JSON IdP error body.
const MaxIdPErrorBodyBytes = 256

// DecodeIdPError parses the OAuth2 error/error_description from an IdP error response.
func DecodeIdPError(body []byte) (idpErr, description string) {
	var p struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &p); err == nil && p.Error != "" {
		return p.Error, p.ErrorDescription
	}
	snippet := string(body)
	if len(snippet) > MaxIdPErrorBodyBytes {
		snippet = snippet[:MaxIdPErrorBodyBytes] + "...(truncated)"
	}
	return "unknown", snippet
}
