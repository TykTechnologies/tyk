//go:build ee || dev

package oauth2tokenexchange

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/internal/event"
	"github.com/TykTechnologies/tyk/internal/oauth2common"
)

// forbiddenIdentityKeys are the PII / token-id fields the no-hashing model
// drops outright (never hashed, never emitted) from logs and audit meta.
var forbiddenIdentityKeys = []string{
	"oauth2_subject_jti",
	"oauth2_subject_sub",
	"sub",
	"jti",
}

func okPayload() EventPayload {
	return EventPayload{
		TraceID:         "0af7651916cd43dd8448eb211c80319c",
		APIID:           "api-1",
		Provider:        "corpIdP",
		Outcome:         oauth2common.OutcomeOK,
		CacheHit:        false,
		DurationMS:      80,
		SubjectAzp:      "agent-app",
		ExchangedAzp:    "downstream-app",
		Audience:        "https://api.internal",
		ScopesRequested: []string{"read", "write"},
	}
}

// TestEventPayload_LogFields_SafeFields pins TC6: the structured log line
// carries the safe fields and none of the dropped identity / token fields.
func TestEventPayload_LogFields_SafeFields(t *testing.T) {
	t.Parallel()

	f := okPayload().LogFields()

	assert.Equal(t, "0af7651916cd43dd8448eb211c80319c", f["trace_id"])
	assert.Equal(t, "api-1", f["oauth2_api_id"])
	assert.Equal(t, "corpIdP", f["oauth2_provider"])
	assert.Equal(t, "ok", f["oauth2_exchange_outcome"])
	assert.Equal(t, false, f["oauth2_exchange_cache_hit"])
	assert.Equal(t, int64(80), f["duration_ms"])
	assert.Equal(t, "agent-app", f["oauth2_subject_azp"])
	assert.Equal(t, "downstream-app", f["oauth2_exchanged_azp"])
	assert.Equal(t, "https://api.internal", f["oauth2_audience"])
	assert.Equal(t, []string{"read", "write"}, f["oauth2_scopes_requested"])

	assertNoForbiddenKeys(t, f)
}

// TestEventPayload_DelegationFields pins the delegation signals: when an actor
// token is attached the log line and audit meta carry oauth2_actor_source,
// oauth2_actor_azp, and oauth2_delegation_observed — and never the actor's
// subject identity. Impersonation (no actor source) emits none of them.
func TestEventPayload_DelegationFields(t *testing.T) {
	t.Parallel()

	delegated := okPayload()
	delegated.ActorSource = "client_credentials"
	delegated.ActorAzp = "tyk-gateway-actor"
	delegated.DelegationObserved = true

	for name, m := range map[string]map[string]interface{}{
		"log":   delegated.LogFields(),
		"audit": delegated.AuditMeta(),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, "client_credentials", m["oauth2_actor_source"])
			assert.Equal(t, "tyk-gateway-actor", m["oauth2_actor_azp"])
			assert.Equal(t, true, m["oauth2_delegation_observed"])
			assertNoForbiddenKeys(t, m)
		})
	}

	impersonation := okPayload().AuditMeta()
	assert.NotContains(t, impersonation, "oauth2_actor_source")
	assert.NotContains(t, impersonation, "oauth2_actor_azp")
	assert.NotContains(t, impersonation, "oauth2_delegation_observed")
}

func TestEventPayload_ResourceOnlyWhenSent(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.Resources = []string{"https://api.internal"}
	assert.Equal(t, []string{"https://api.internal"}, p.LogFields()["oauth2_resource"])
	assert.Equal(t, []string{"https://api.internal"}, p.AuditMeta()["oauth2_resource"])

	p.Audience = "abc123"
	p.Resources = nil
	assert.NotContains(t, p.LogFields(), "oauth2_resource")
	assert.NotContains(t, p.AuditMeta(), "oauth2_resource")
}

func TestEventPayload_ResourceIsBounded(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("r", oauth2common.MaxIdPErrorBodyBytes+10)
	p := okPayload()
	p.Resources = []string{long}
	got := p.LogFields()["oauth2_resource"].([]string)
	require.Len(t, got, 1)
	assert.Equal(t, long[:oauth2common.MaxIdPErrorBodyBytes]+truncatedSuffix, got[0])

	many := make([]string, maxLoggedResources+5)
	for i := range many {
		many[i] = fmt.Sprintf("https://r%d", i)
	}
	p.Resources = many
	for _, fields := range []map[string]interface{}{p.LogFields(), p.AuditMeta()} {
		got := fields["oauth2_resource"].([]string)
		require.Len(t, got, maxLoggedResources+1)
		assert.Equal(t, many[:maxLoggedResources], got[:maxLoggedResources])
		assert.Equal(t, truncatedSuffix, got[maxLoggedResources])
	}
	assert.Len(t, p.Resources, maxLoggedResources+5, "capping must not mutate the payload")
}

// TestEventPayload_LogFields_FailureCarriesIdPError pins TC6's failure variant.
func TestEventPayload_LogFields_FailureCarriesIdPError(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.Outcome = oauth2common.OutcomeIdPError
	p.IdpError = "invalid_grant"
	p.IdpErrorDesc = "subject token expired"

	f := p.LogFields()
	assert.Equal(t, "idp_error", f["oauth2_exchange_outcome"])
	assert.Equal(t, "invalid_grant", f["oauth2_idp_error"])
	assert.Equal(t, "subject token expired", f["oauth2_idp_error_description"])
	assertNoForbiddenKeys(t, f)
}

// TestEventPayload_LogFields_OmitsEmptyParty pins that absent party identifiers
// stay absent rather than emitting empty strings.
func TestEventPayload_LogFields_OmitsEmptyParty(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.ExchangedAzp = ""
	p.TraceID = ""

	f := p.LogFields()
	assert.NotContains(t, f, "oauth2_exchanged_azp")
	assert.NotContains(t, f, "trace_id")
	assert.Contains(t, f, "oauth2_subject_azp")
}

// TestEventPayload_LogFields_CapsIdPErrorDescription pins that an oversized IdP
// error description is length-capped before it reaches the log line.
func TestEventPayload_LogFields_CapsIdPErrorDescription(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.Outcome = oauth2common.OutcomeIdPError
	p.IdpError = "server_error"
	p.IdpErrorDesc = strings.Repeat("x", oauth2common.MaxIdPErrorBodyBytes+500)

	desc, _ := p.LogFields()["oauth2_idp_error_description"].(string)
	assert.LessOrEqual(t, len(desc), oauth2common.MaxIdPErrorBodyBytes+len("...(truncated)"))
}

// TestEventPayload_CapsIdPErrorCode pins that an oversized IdP error *code* is
// length-capped on both the log line and the audit meta. The OAuth2 error code
// is short by spec, but the IdP is untrusted and may return an arbitrary value.
func TestEventPayload_CapsIdPErrorCode(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.Outcome = oauth2common.OutcomeIdPError
	p.IdpError = strings.Repeat("x", oauth2common.MaxIdPErrorBodyBytes+500)

	logErr, _ := p.LogFields()["oauth2_idp_error"].(string)
	assert.LessOrEqual(t, len(logErr), oauth2common.MaxIdPErrorBodyBytes+len("...(truncated)"))

	auditErr, _ := p.AuditMeta()["oauth2_idp_error"].(string)
	assert.LessOrEqual(t, len(auditErr), oauth2common.MaxIdPErrorBodyBytes+len("...(truncated)"))
}

// TestEventPayload_CapsAzpFields pins that the authorized-party fields are
// length-capped on both the log line and the audit meta. SubjectAzp is a claim
// on the unverified inbound token and ExchangedAzp comes from the IdP response
// body, so neither value is trusted with unbounded size.
func TestEventPayload_CapsAzpFields(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.SubjectAzp = strings.Repeat("a", oauth2common.MaxIdPErrorBodyBytes+500)
	p.ExchangedAzp = strings.Repeat("b", oauth2common.MaxIdPErrorBodyBytes+500)

	maxLen := oauth2common.MaxIdPErrorBodyBytes + len("...(truncated)")
	for _, m := range []map[string]interface{}{p.LogFields(), p.AuditMeta()} {
		subject, _ := m["oauth2_subject_azp"].(string)
		assert.LessOrEqual(t, len(subject), maxLen)
		exchanged, _ := m["oauth2_exchanged_azp"].(string)
		assert.LessOrEqual(t, len(exchanged), maxLen)
	}
}

// TestEventPayload_CapsActorAzp pins that the actor authorized-party field is
// length-capped like the other azp fields: for the header/static sources it is
// an azp claim decoded from an unverified caller-supplied token, so its size
// is attacker-controlled up to the request header limit.
func TestEventPayload_CapsActorAzp(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.ActorSource = "header"
	p.ActorAzp = strings.Repeat("c", oauth2common.MaxIdPErrorBodyBytes+500)

	maxLen := oauth2common.MaxIdPErrorBodyBytes + len(truncatedSuffix)
	for _, m := range []map[string]interface{}{p.LogFields(), p.AuditMeta()} {
		actor, _ := m["oauth2_actor_azp"].(string)
		assert.LessOrEqual(t, len(actor), maxLen)
	}
}

// TestEventPayload_AuditMeta_Succeeded pins TC7: a successful exchange's audit
// meta carries the oauth2_-namespaced safe fields and no identity/token.
func TestEventPayload_AuditMeta_Succeeded(t *testing.T) {
	t.Parallel()

	meta := okPayload().AuditMeta()

	assert.Equal(t, "api-1", meta["oauth2_api_id"])
	assert.Equal(t, "corpIdP", meta["oauth2_provider"])
	assert.Equal(t, "ok", meta["oauth2_exchange_outcome"])
	assert.Equal(t, "https://api.internal", meta["oauth2_audience"])
	assert.Equal(t, []string{"read", "write"}, meta["oauth2_scopes_requested"])
	assert.Equal(t, "agent-app", meta["oauth2_subject_azp"])
	assert.Equal(t, "downstream-app", meta["oauth2_exchanged_azp"])
	assert.Equal(t, false, meta["oauth2_exchange_cache_hit"])

	// duration_ms is a log-only field; it must not ride on the audit meta.
	assert.NotContains(t, meta, "duration_ms")

	assertNoForbiddenKeys(t, meta)
}

// TestEventPayload_AuditMeta_FailedCarriesIdPError pins TC8.
func TestEventPayload_AuditMeta_FailedCarriesIdPError(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.Outcome = oauth2common.OutcomeIdPError
	p.IdpError = "invalid_grant"

	meta := p.AuditMeta()
	assert.Equal(t, "idp_error", meta["oauth2_exchange_outcome"])
	assert.Equal(t, "invalid_grant", meta["oauth2_idp_error"])
	assertNoForbiddenKeys(t, meta)
}

// TestEventPayload_UnexpectedTokenTypeFields pins that a refused token type is
// logged and audited with both types (the issued one capped, being
// IdP-supplied) and without the idp_error fields, which describe IdP failures.
func TestEventPayload_UnexpectedTokenTypeFields(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.Outcome = oauth2common.OutcomeUnexpectedTokenType
	p.RequestedTokenType = oas.OAuth2TokenTypeAccessToken
	p.IssuedTokenType = "urn:ietf:params:oauth:token-type:id_token"

	for name, fields := range map[string]map[string]interface{}{"log": p.LogFields(), "audit": p.AuditMeta()} {
		assert.Equal(t, "unexpected_token_type", fields["oauth2_exchange_outcome"], name)
		assert.Equal(t, oas.OAuth2TokenTypeAccessToken, fields["oauth2_requested_token_type"], name)
		assert.Equal(t, "urn:ietf:params:oauth:token-type:id_token", fields["oauth2_issued_token_type"], name)
		assert.NotContains(t, fields, "oauth2_idp_error", name)
		assertNoForbiddenKeys(t, fields)
	}

	p.IssuedTokenType = strings.Repeat("x", 4*oauth2common.MaxIdPErrorBodyBytes)
	got, _ := p.LogFields()["oauth2_issued_token_type"].(string)
	assert.True(t, strings.HasSuffix(got, "...(truncated)"), "issued_token_type must be capped")

	// The fields only appear on this outcome.
	ok := okPayload()
	ok.RequestedTokenType, ok.IssuedTokenType = "a", "b"
	assert.NotContains(t, ok.LogFields(), "oauth2_issued_token_type")
}

// TestEventPayload_AuditDecision pins TC7/TC8/TC14: ok → Succeeded; idp_error
// and no_matching_provider → Failed; misconfig → no audit event.
func TestEventPayload_AuditDecision(t *testing.T) {
	t.Parallel()

	tests := []struct {
		outcome   oauth2common.OutcomeKind
		wantEvent event.Event
		wantAudit bool
	}{
		{oauth2common.OutcomeOK, event.OAuth2ExchangeSucceeded, true},
		{oauth2common.OutcomeIdPError, event.OAuth2ExchangeFailed, true},
		{oauth2common.OutcomeNoMatchingProvider, event.OAuth2ExchangeFailed, true},
		{oauth2common.OutcomeUnexpectedTokenType, event.OAuth2ExchangeFailed, true},
		{oauth2common.OutcomeMisconfig, "", false},
	}
	for _, tt := range tests {
		t.Run(string(tt.outcome), func(t *testing.T) {
			t.Parallel()
			p := okPayload()
			p.Outcome = tt.outcome
			ev, audit := p.AuditDecision()
			assert.Equal(t, tt.wantAudit, audit)
			if tt.wantAudit {
				assert.Equal(t, tt.wantEvent, ev)
			}
		})
	}
}

// TestEventPayload_CacheHitFieldFlows pins TC9: a cache-hit success carries
// oauth2_exchange_cache_hit=true on both the log line and the audit meta, and still
// audits as a success.
func TestEventPayload_CacheHitFieldFlows(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.CacheHit = true

	assert.Equal(t, true, p.LogFields()["oauth2_exchange_cache_hit"])
	assert.Equal(t, true, p.AuditMeta()["oauth2_exchange_cache_hit"])
	ev, audit := p.AuditDecision()
	assert.True(t, audit)
	assert.Equal(t, event.OAuth2ExchangeSucceeded, ev)
}

// TestEventPayload_NoRawTokenAnywhere pins that neither transform leaks the
// raw inbound or exchanged token (the payload has no token field at all).
func TestEventPayload_NoRawTokenAnywhere(t *testing.T) {
	t.Parallel()

	p := okPayload()
	p.Outcome = oauth2common.OutcomeIdPError
	p.IdpError = "invalid_grant"
	p.IdpErrorDesc = "token rejected"

	for _, m := range []map[string]interface{}{p.LogFields(), p.AuditMeta()} {
		for k, v := range m {
			s := strings.ToLower(fmt.Sprintf("%s=%v", k, v))
			assert.NotContains(t, s, "bearer ")
			assert.NotContains(t, s, "eyj") // base64url JWT header prefix
		}
	}
}

func assertNoForbiddenKeys(t *testing.T, m map[string]interface{}) {
	t.Helper()
	for _, k := range forbiddenIdentityKeys {
		assert.NotContains(t, m, k, "field %q must never be emitted (no-hashing identity model)", k)
	}
}
