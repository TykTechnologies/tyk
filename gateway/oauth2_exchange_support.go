package gateway

import (
	"fmt"

	"github.com/TykTechnologies/tyk/apidef/oas"
)

// validateOAuth2ExchangeSupport refuses a definition that holds a token
// exchange grant this gateway cannot run, even when token exchange, the scheme
// or authentication is switched off. Serving it would forward the caller's
// sign-in token upstream.
func validateOAuth2ExchangeSupport(def *oas.OAS) error {
	if def == nil {
		return nil
	}
	if scheme, provider, found := def.FindIDJAGProvider(); found {
		return fmt.Errorf("oauth2 scheme %q: tokenExchange.provider %q grantType %q is not supported by this gateway",
			scheme, provider, oas.OAuth2ProviderGrantIDJAG)
	}
	return nil
}
