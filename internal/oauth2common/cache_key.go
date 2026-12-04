package oauth2common

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	"github.com/TykTechnologies/tyk/apidef/oas"
)

const cacheKeyPrefix = "oauth2:exchange:"

// CacheKeyInput holds the components of a token exchange cache key.
type CacheKeyInput struct {
	Issuer       string
	SubjectID    string
	APIID        string
	Audience     string
	Scopes       []string
	ProviderName string
	// TenantEndpoint is the claim-resolved token endpoint when it differs
	// from the provider's configured one; empty for static endpoints. It
	// keys the cache per tenant for IdPs whose tenants share one issuer.
	TenantEndpoint string
	// Resources are the RFC 8707 resource values sent to the IdP. A list
	// that is just the audience, when that audience is itself derived as the
	// resource (oas.IsResourceIndicator), adds nothing the key does not
	// already hold, so it is left out: keys for providers that send no
	// resource, or only the derived audience, are the same as before the
	// field existed.
	Resources []string
}

// Build returns the cache key for this input as a hex-encoded SHA-256 with the oauth2:exchange: prefix.
func (k CacheKeyInput) Build() string {
	sorted := make([]string, len(k.Scopes))
	copy(sorted, k.Scopes)
	sort.Strings(sorted)
	// Issuer scopes SubjectID: a "sub" is only unique within its issuer.
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%s",
		k.Issuer, k.SubjectID, k.APIID, k.Audience,
		strings.Join(sorted, " "), k.ProviderName)
	// Appended only when set so keys for static-endpoint providers are
	// unchanged by the field's introduction. Each appended field is
	// length-prefixed so a value containing the separator cannot pass for
	// another field (a templated tenant endpoint ending in "|resources=...").
	if k.TenantEndpoint != "" {
		raw += fmt.Sprintf("|%d:%s", len(k.TenantEndpoint), k.TenantEndpoint)
	}
	if k.keyedResources() {
		resources := make([]string, len(k.Resources))
		copy(resources, k.Resources)
		sort.Strings(resources)
		joined := strings.Join(resources, " ")
		raw += fmt.Sprintf("|resources=%d:%s", len(joined), joined)
	}
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%s%x", cacheKeyPrefix, h)
}

// keyedResources reports whether Resources distinguishes the key: false when
// empty, or when it is only an audience that would be derived as the resource
// anyway. A non-URL audience listed explicitly (resources: [<app GUID>]) is
// keyed, because the derived target for that audience sends no resource.
func (k CacheKeyInput) keyedResources() bool {
	if len(k.Resources) == 0 {
		return false
	}
	return len(k.Resources) != 1 || k.Resources[0] != k.Audience || !oas.IsResourceIndicator(k.Audience)
}
