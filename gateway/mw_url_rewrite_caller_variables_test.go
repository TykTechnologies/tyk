package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

const callerVarsSecret = "SECRETVALUE"

func startCallerVariablesGateway(t *testing.T) *Test {
	t.Helper()
	t.Setenv("TYK_SECRET_DEMO", "ENVVALUE")
	ts := StartTest(func(conf *config.Config) {
		conf.Secrets = map[string]string{"foo": callerVarsSecret}
	})
	t.Cleanup(ts.Close)
	return ts
}

// TestURLRewrite_CallerVariablesNotResolved shows that variable references the
// API client puts in the request URL reach the upstream as plain text, whether
// or not match_pattern matches, while references the API manager writes in
// rewrite_to still resolve.
func TestURLRewrite_CallerVariablesNotResolved(t *testing.T) {
	ts := startCallerVariablesGateway(t)

	tcs := []struct {
		name               string
		pattern, rewriteTo string
		triggers           []apidef.RoutingTrigger
		headers            map[string]string
		in, want           string
	}{
		{
			name:    "no match keeps the client's reference",
			pattern: `^/nomatch/q$`, rewriteTo: "/rewritten",
			in: "/nomatch/q?x=$secret_conf.foo", want: "/nomatch/q?x=$secret_conf.foo",
		},
		{
			name:    "no match keeps a reference to an unknown secret",
			pattern: `^/unknown/q$`, rewriteTo: "/rewritten",
			in: "/unknown/q?x=$secret_conf.nope", want: "/unknown/q?x=$secret_conf.nope",
		},
		{
			name:    "no match keeps an environment reference",
			pattern: `^/nomatch/q$`, rewriteTo: "/rewritten",
			in: "/nomatch/q?x=$secret_env.DEMO", want: "/nomatch/q?x=$secret_env.DEMO",
		},
		{
			name:    "no match keeps a request context reference",
			pattern: `^/nomatch/q$`, rewriteTo: "/rewritten",
			headers: map[string]string{"X-Id": "abc"},
			in:      "/nomatch/q?x=$tyk_context.headers_X_Id", want: "/nomatch/q?x=$tyk_context.headers_X_Id",
		},
		{
			name:    "no match keeps an inline kv reference",
			pattern: `^/nomatch/q$`, rewriteTo: "/rewritten",
			in: "/nomatch/q?x=$kv{secrets:foo}", want: "/nomatch/q?x=$kv{secrets:foo}",
		},
		{
			name:    "capture keeps the client's reference",
			pattern: `^/capture/q\?x=(.*)$`, rewriteTo: "/api/$1",
			in: "/capture/q?x=$secret_conf.foo", want: "/api/$secret_conf.foo",
		},
		{
			name:    "capture keeps an inline kv reference",
			pattern: `^/capture/q\?x=(.*)$`, rewriteTo: "/api/$1",
			in: "/capture/q?x=$kv{secrets:foo}", want: "/api/$kv{secrets:foo}",
		},
		{
			name:    "capture keeps a reference to an unknown secret",
			pattern: `^/capture/q\?x=(.*)$`, rewriteTo: "/api/$1",
			in: "/capture/q?x=$secret_conf.nope", want: "/api/$secret_conf.nope",
		},
		{
			name:    "percent-encoded capture stays encoded",
			pattern: `^/encoded/q\?x=(.*)$`, rewriteTo: "/api/$1",
			in: "/encoded/q?x=%24secret_conf.foo", want: "/api/%24secret_conf.foo",
		},
		{
			name:    "capture matched against the decoded URL keeps the client's reference",
			pattern: `^/decoded/q\?x=(\$.*)$`, rewriteTo: "/api/$1",
			in: "/decoded/q?x=%24secret_conf.foo", want: "/api/$secret_conf.foo",
		},
		{
			name:    "capture can't choose which secret the template reads",
			pattern: `^/name/q\?x=(.*)$`, rewriteTo: "/api/$secret_conf.$1",
			in: "/name/q?x=foo", want: "/api/$secret_conf.foo",
		},
		{
			name:    "capture holding another capture's number is not spliced again",
			pattern: `^/splice/q\?a=([^&]*)&b=(.*)$`, rewriteTo: "/api/$1/$2",
			in: "/splice/q?a=$2&b=B", want: "/api/$2/B",
		},
		{
			name:    "$1 does not replace the start of $10",
			pattern: `^/ten/(a)/(b)/(c)/(d)/(e)/(f)/(g)/(h)/(i)/(j)$`, rewriteTo: "/api/$1/$10",
			in: "/ten/a/b/c/d/e/f/g/h/i/j", want: "/api/a/j",
		},
		{
			name:    "a capture number with a leading zero inserts nothing",
			pattern: `^/zero/(a)$`, rewriteTo: "/api/$01",
			in: "/zero/a", want: "/api/",
		},
		{
			name:    "trigger capture keeps the client's reference",
			pattern: `^/trigger/q\?x=(.*)$`, rewriteTo: "/no-trigger",
			triggers: []apidef.RoutingTrigger{{
				On: apidef.Any,
				Options: apidef.RoutingTriggerOptions{
					HeaderMatches: map[string]apidef.StringRegexMap{"X-Go": {MatchPattern: ".+"}},
				},
				RewriteTo: "/trigger/$1",
			}},
			headers: map[string]string{"X-Go": "1"},
			in:      "/trigger/q?x=$secret_conf.foo", want: "/trigger/$secret_conf.foo",
		},
		{
			name:    "API manager's secret reference resolves",
			pattern: `^/operator/q$`, rewriteTo: "/api/$secret_conf.foo",
			in: "/operator/q", want: "/api/" + callerVarsSecret,
		},
		{
			name:    "API manager's reference to an unknown secret is removed",
			pattern: `^/operator/q$`, rewriteTo: "/api/$secret_conf.nope",
			in: "/operator/q", want: "/api/",
		},
		{
			name:    "API manager's inline kv reference resolves",
			pattern: `^/operator/q$`, rewriteTo: "/api/$kv{secrets:foo}",
			in: "/operator/q", want: "/api/" + callerVarsSecret,
		},
		{
			name:    "API manager's environment reference resolves",
			pattern: `^/operator/q$`, rewriteTo: "/api/$secret_env.DEMO",
			in: "/operator/q", want: "/api/ENVVALUE",
		},
		{
			name:    "API manager's secret and the client's capture together",
			pattern: `^/both/q\?x=(.*)$`, rewriteTo: "/api/$1?auth=$secret_conf.foo",
			in: "/both/q?x=$secret_conf.foo", want: "/api/$secret_conf.foo?auth=" + callerVarsSecret,
		},
		{
			name:    "API manager's request context reference resolves",
			pattern: `^/ctx/q$`, rewriteTo: "/api/$tyk_context.headers_X_Id",
			headers: map[string]string{"X-Id": "abc"},
			in:      "/ctx/q", want: "/api/abc",
		},
		{
			name:    "request context value holding a reference is not resolved",
			pattern: `^/ctx/q$`, rewriteTo: "/api/$tyk_context.headers_X_Id",
			headers: map[string]string{"X-Id": "$secret_conf.foo"},
			in:      "/ctx/q", want: "/api/" + url.QueryEscape("$secret_conf.foo"),
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.in, nil)
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			ctxSetData(r, map[string]interface{}{"headers_X_Id": r.Header.Get("X-Id")})
			for _, trigger := range tc.triggers {
				for name, m := range trigger.Options.HeaderMatches {
					require.NoError(t, m.Init())
					trigger.Options.HeaderMatches[name] = m
				}
			}

			got, err := ts.Gw.urlRewrite(&apidef.URLRewriteMeta{
				MatchPattern: tc.pattern,
				RewriteTo:    tc.rewriteTo,
				Triggers:     tc.triggers,
			}, r)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestURLRewrite_CallerVariablesNotSentUpstream sends requests through classic
// and OAS APIs, keyless and keyed, and checks that the upstream receives the
// API client's reference text, never the secret value.
func TestURLRewrite_CallerVariablesNotSentUpstream(t *testing.T) {
	ts := startCallerVariablesGateway(t)

	upstreamURI := func(t *testing.T, body []byte) string {
		t.Helper()
		var resp TestHttpResponse
		require.NoError(t, json.Unmarshal(body, &resp), "response did not come from the API's upstream: %s", body)
		uri, err := url.QueryUnescape(resp.URI)
		require.NoError(t, err)
		return uri
	}

	expectReference := func(ref string) func([]byte) bool {
		return func(body []byte) bool {
			uri := upstreamURI(t, body)
			assert.NotContains(t, uri, callerVarsSecret)
			assert.NotContains(t, uri, "ENVVALUE")
			assert.NotContains(t, uri, "META-SECRET")
			assert.Contains(t, uri, ref)
			return true
		}
	}

	keyedAPI := func(apiID string) func(*APISpec) {
		build := classicRewriteAPI(apiID, "/api/$1")
		return func(spec *APISpec) {
			build(spec)
			spec.UseKeylessAccess = false
		}
	}

	specs := BuildAPI(
		classicRewriteAPI("keyless", "/api/$1"),
		keyedAPI("keyed"),
		func(spec *APISpec) {
			spec.APIID = "nomatch"
			spec.Proxy.ListenPath = "/nomatch/"
			spec.Proxy.StripListenPath = true
			spec.UseKeylessAccess = true
			UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
				v.ExtendedPaths.URLRewrite = []apidef.URLRewriteMeta{{
					Path:         "/q",
					Method:       http.MethodGet,
					MatchPattern: `^/nomatch/q$`,
					RewriteTo:    "/rewritten",
				}}
			})
		},
	)
	ts.Gw.LoadAPI(append(specs, oasRewriteAPI(t, "oas", "/api/$1"))...)

	_, key := ts.CreateSession(func(s *user.SessionState) {
		s.MetaData = map[string]interface{}{"tenant": "META-SECRET"}
		s.AccessRights = map[string]user.AccessDefinition{"keyed": {APIID: "keyed", Versions: []string{"v1"}}}
	})
	keyHeader := map[string]string{"Authorization": key}

	refs := []string{"$secret_conf.foo", "$secret_env.DEMO", "$secret_conf.nope"}

	for _, ref := range refs {
		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/nomatch/q?x=" + ref, Code: http.StatusOK, BodyMatchFunc: expectReference("/q?x=" + ref)},
			{Path: "/nomatch/q?x=" + url.QueryEscape(ref), Code: http.StatusOK, BodyMatchFunc: expectReference("/q?x=" + ref)},
			{Path: "/keyless/q?u=" + ref, Code: http.StatusOK, BodyMatchFunc: expectReference("/api/" + ref)},
			{Path: "/oas/q?u=" + ref, Code: http.StatusOK, BodyMatchFunc: expectReference("/api/" + ref)},
			{Path: "/keyed/q?u=" + ref, Headers: keyHeader, Code: http.StatusOK, BodyMatchFunc: expectReference("/api/" + ref)},
		}...)
	}

	_, _ = ts.Run(t, test.TestCase{
		Path: "/keyed/q?u=$tyk_meta.tenant", Headers: keyHeader, Code: http.StatusOK,
		BodyMatchFunc: expectReference("/api/$tyk_meta.tenant"),
	})
}
