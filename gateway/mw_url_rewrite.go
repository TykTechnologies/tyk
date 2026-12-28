package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/storage/kv/resolver"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/regexp"
	"github.com/TykTechnologies/tyk/user"
)

const (
	metaLabel        = "$tyk_meta."
	contextLabel     = "$tyk_context."
	consulLabel      = "$secret_consul."
	vaultLabel       = "$secret_vault."
	envLabel         = "$secret_env."
	secretsConfLabel = "$secret_conf."
	fileLabel        = "$secret_file."
	triggerKeyPrefix = "trigger"
	triggerKeySep    = "-"
)

var dollarMatch = regexp.MustCompile(`\$\d+`)
var contextMatch = regexp.MustCompile(`\$tyk_context.([A-Za-z0-9_\-\.]+)`)
var consulMatch = regexp.MustCompile(`\$secret_consul.([A-Za-z0-9_\/\-\.]+)`)
var vaultMatch = regexp.MustCompile(`\$secret_vault.([A-Za-z0-9_\/\-\.]+)`)
var envValueMatch = regexp.MustCompile(`\$secret_env.([A-Za-z0-9_\-\.]+)`)
var metaMatch = regexp.MustCompile(`\$tyk_meta.([A-Za-z0-9_\-\.]+)`)
var secretsConfMatch = regexp.MustCompile(`\$secret_conf.([A-Za-z0-9[.\-\_]+)`)
var fileMatch = regexp.MustCompile(`\$secret_file\.([A-Za-z0-9_\/\-\.]+)`)

func (gw *Gateway) urlRewrite(meta *apidef.URLRewriteMeta, r *http.Request) (string, error) {
	target, _, err := gw.rewriteTarget(meta, r)
	return target, err
}

// rewriteTarget rewrites the request URL with meta and also returns the
// rewrite_to template that was selected: the rule's own, or the matched
// trigger's.
func (gw *Gateway) rewriteTarget(meta *apidef.URLRewriteMeta, r *http.Request) (string, string, error) {
	rawPath := r.URL.String()
	path := rawPath

	log.Debug("Inbound path: ", path)

	if meta.MatchRegexp == nil {
		var err error
		meta.MatchRegexp, err = regexp.Compile(meta.MatchPattern)
		if err != nil {
			return path, "", fmt.Errorf("URLRewrite regexp error %s", meta.MatchPattern)
		}
	}

	// Check triggers
	rewriteToPath := meta.RewriteTo
	if len(meta.Triggers) > 0 {
		// This feature uses context, we must force it if it doesn't exist
		forceContextData(r)

		for tn, triggerOpts := range meta.Triggers {
			if checkTriggerOptions(r, triggerOpts.Options, triggerOpts.On, tn) {
				rewriteToPath = triggerOpts.RewriteTo
				break
			}
		}
	}

	matchGroups := meta.MatchRegexp.FindAllStringSubmatch(path, -1)
	if len(matchGroups) == 0 && containsEscapedChars(rawPath) {
		unescapedPath, err := url.PathUnescape(rawPath)
		if err != nil {
			return unescapedPath, "", fmt.Errorf("failed to decode URL path: %s", rawPath)
		}

		matchGroups = meta.MatchRegexp.FindAllStringSubmatch(unescapedPath, -1)
	}

	// Make sure it matches the string
	log.Debug("Rewriter checking matches, len is: ", len(matchGroups))
	// The API client's URL is sent on as it is: variables are resolved only
	// in the rewrite_to template that the API manager wrote.
	if len(matchGroups) == 0 {
		return path, rewriteToPath, nil
	}

	// Each secret is resolved once, so the host check below compares against
	// the values this rewrite used, without a second lookup in the secret store.
	varsReq := r
	if strings.Contains(rewriteToPath, "$secret_") {
		varsReq = r.WithContext(context.WithValue(r.Context(), resolvedSecretsKey{}, map[string]string{}))
	}

	newpath := gw.expandRewriteTo(varsReq, rewriteToPath, matchGroups[0])
	newpath = keepSingleLeadingSlash(rewriteToPath, newpath)

	log.Debug("URL Re-written from: ", path)
	log.Debug("URL Re-written to: ", newpath)

	// put url_rewrite path to context to be used in ResponseTransformMiddleware
	ctxSetUrlRewritePath(r, r.URL.Path)

	if gw.requestValueSetsHost(varsReq, rewriteToPath, newpath) {
		return path, "", errRewriteHostFromRequest
	}

	return newpath, rewriteToPath, nil
}

// expandRewriteTo builds the rewritten URL from rewriteTo. It resolves
// variables only in the text of rewriteTo itself, then inserts each numbered
// capture as it is, in one pass. Text from the request is therefore never read
// as a variable, or as another capture. A capture that the pattern does not
// have is inserted as an empty string.
func (gw *Gateway) expandRewriteTo(r *http.Request, rewriteTo string, captures []string) string {
	refs := dollarMatch.FindAllStringIndex(rewriteTo, -1)
	if len(refs) == 0 {
		return gw.ReplaceTykVariables(r, rewriteTo, true)
	}

	var b strings.Builder
	b.Grow(len(rewriteTo))
	last := 0
	for _, ref := range refs {
		b.WriteString(gw.ReplaceTykVariables(r, rewriteTo[last:ref[0]], true))
		// $01 names no capture, as before: only the exact $N of a group counts.
		num := rewriteTo[ref[0]+1 : ref[1]]
		if i, err := strconv.Atoi(num); err == nil && i < len(captures) && strconv.Itoa(i) == num {
			b.WriteString(captures[i])
		}
		last = ref[1]
	}
	b.WriteString(gw.ReplaceTykVariables(r, rewriteTo[last:], true))

	return b.String()
}

// loopControlParams are the query parameters DummyProxyHandler reads to
// control a loop: the method of the looped request, the loop limit and
// whether rate limits and quotas are checked.
var loopControlParams = []string{"method", "loop_limit", "check_limits"}

// loopControlsFromTemplate makes the loop control parameters of a loop
// target's query come only from the selected rewrite template. Capture groups
// and variables substituted into the template can carry client input, such as
// the request's own query string, so any control parameter they bring in is
// dropped. A template value that itself holds a variable is dropped too.
//
// It works on the query of the parsed target, which is the query
// DummyProxyHandler reads.
func loopControlsFromTemplate(template, rawQuery string) string {
	allowed := url.Values{}
	templateURL, _, _ := strings.Cut(template, "#")
	if _, templateQuery, ok := strings.Cut(templateURL, "?"); ok {
		values, _ := url.ParseQuery(templateQuery)
		for _, name := range loopControlParams {
			value := values.Get(name)
			if value == "" {
				continue
			}

			if strings.Contains(value, "$") {
				log.WithField("param", name).Warning("URL rewrite: loop control parameters must be literal values, ignoring one that uses a variable")
				continue
			}

			allowed.Set(name, value)
		}
	}

	query, _ := url.ParseQuery(rawQuery)

	changed := len(allowed) > 0
	for _, name := range loopControlParams {
		if _, found := query[name]; found {
			changed = true
		}
		query.Del(name)
	}

	if !changed {
		return rawQuery
	}

	for name, values := range allowed {
		query[name] = values
	}

	return query.Encode()
}

// errRewriteHostFromRequest is returned when a value from the request would
// set the scheme, user info, host or port of the rewritten URL.
var errRewriteHostFromRequest = errors.New("the rewritten URL can't take its host from the request")

// resolvedSecretsKey is the context key of a map from secret reference to the
// value it resolved to. When a request carries one, replaceVariables reuses
// those values instead of asking the secret store again.
type resolvedSecretsKey struct{}

// keepSingleLeadingSlash keeps a rewritten path that the API manager started
// with a single "/" from starting with "//". An empty value at the start, as
// with "/$1/$2" and an empty $1, would otherwise make the rest read as a host
// and be dropped from the path.
func keepSingleLeadingSlash(rewriteTo, rewritten string) string {
	if strings.HasPrefix(rewriteTo, "/") && !strings.HasPrefix(rewriteTo, "//") && strings.HasPrefix(rewritten, "//") {
		return "/" + strings.TrimLeft(rewritten, "/")
	}
	return rewritten
}

// requestValueSetsHost reports whether values from the request changed the
// scheme, user info, host or port of rewritten, the result of rewriteTo. Only
// a host that the API manager wrote, literally or through a variable only they
// set, may send the request to another server or, through tyk://, to another
// API.
//
// It rebuilds the rewrite with every request value (numbered captures and
// $tyk_context variables) left empty, and compares the two URLs. That second
// pass runs only when the rewritten URL has a host and rewriteTo has a
// variable; a rewrite_to without variables was written by the API manager.
func (gw *Gateway) requestValueSetsHost(r *http.Request, rewriteTo, rewritten string) bool {
	if !strings.Contains(rewritten, "//") || !strings.Contains(rewriteTo, "$") {
		return false
	}

	got, err := url.Parse(rewritten)
	if err != nil || got.Host == "" {
		return false
	}

	withoutRequest := r.WithContext(r.Context())
	ctxSetData(withoutRequest, map[string]interface{}{})

	apiManagerOnly := gw.expandRewriteTo(withoutRequest, rewriteTo, nil)
	apiManagerOnly = keepSingleLeadingSlash(rewriteTo, apiManagerOnly)

	want, err := url.Parse(apiManagerOnly)
	if err != nil {
		return true
	}

	return !strings.EqualFold(got.Scheme, want.Scheme) ||
		!strings.EqualFold(got.Host, want.Host) ||
		got.User.String() != want.User.String()
}

// ReplaceTykVariables implements a variable replacement hook. It will replace
// the template `in`. If `escape` is true, the values get escaped as a query
// parameter for a HTTP request would. If no replacement has been made, `in`
// is returned without modification.
func (gw *Gateway) ReplaceTykVariables(r *http.Request, in string, escape bool) string {
	// kv:// and $kv{} tokens in API definitions are resolved once at API load
	// (replaceSecrets), so they rarely reach this point. When that load-time
	// pass fails, the spec keeps its literal tokens — this pass then resolves
	// them per request for the strings routed through here (the spec itself
	// is only fixed by a successful reload). It also covers strings that
	// never went through the API-definition loader.
	if gw.kvResolver != nil && resolver.ContainsReferences([]byte(in)) {
		if resolved, err := gw.kvResolver.Resolve(r.Context(), in); err == nil {
			in = resolved
		}
	}

	if strings.Contains(in, secretsConfLabel) {
		contextData := ctxGetData(r)
		vars := secretsConfMatch.FindAllString(in, -1)
		in = gw.replaceVariables(r.Context(), in, vars, contextData, secretsConfLabel, escape)
	}

	if strings.Contains(in, envLabel) {
		contextData := ctxGetData(r)
		vars := envValueMatch.FindAllString(in, -1)
		in = gw.replaceVariables(r.Context(), in, vars, contextData, envLabel, escape)
	}

	if strings.Contains(in, vaultLabel) {
		contextData := ctxGetData(r)
		vars := vaultMatch.FindAllString(in, -1)
		in = gw.replaceVariables(r.Context(), in, vars, contextData, vaultLabel, escape)
	}

	if strings.Contains(in, consulLabel) {
		contextData := ctxGetData(r)
		vars := consulMatch.FindAllString(in, -1)
		in = gw.replaceVariables(r.Context(), in, vars, contextData, consulLabel, escape)
	}

	if strings.Contains(in, fileLabel) {
		contextData := ctxGetData(r)
		vars := fileMatch.FindAllString(in, -1)
		in = gw.replaceVariables(r.Context(), in, vars, contextData, fileLabel, escape)
	}

	if strings.Contains(in, contextLabel) {
		contextData := ctxGetData(r)
		vars := contextMatch.FindAllString(in, -1)
		in = gw.replaceVariables(r.Context(), in, vars, contextData, contextLabel, escape)
	}

	if strings.Contains(in, metaLabel) {
		vars := metaMatch.FindAllString(in, -1)
		session := ctxGetSession(r)
		if session == nil {
			in = gw.replaceVariables(r.Context(), in, vars, nil, metaLabel, escape)
		} else {
			in = gw.replaceVariables(r.Context(), in, vars, session.MetaData, metaLabel, escape)
		}
	}
	//todo add config_data
	return in
}

func (gw *Gateway) replaceVariables(
	reqCtx context.Context,
	in string,
	vars []string,
	vals map[string]interface{},
	label string,
	escape bool,
) string {

	emptyStringFn := func(key, in, val string) string {
		in = strings.Replace(in, val, "", -1)
		log.WithFields(logrus.Fields{
			"key":       key,
			"value":     val,
			"in string": in,
		}).Debug("Replaced with an empty string")

		return in
	}

	for _, v := range vars {
		key := strings.Replace(v, label, "", 1)

		switch label {

		case secretsConfLabel, envLabel, vaultLabel, consulLabel, fileLabel:

			ref := dollarSecretToKVRef(label, key)
			resolved, recording := reqCtx.Value(resolvedSecretsKey{}).(map[string]string)
			if val, ok := resolved[ref]; recording && ok {
				in = strings.ReplaceAll(in, v, val)
				continue
			}

			val, err := gw.kvResolver.Resolve(reqCtx, ref)
			if err != nil {
				if recording {
					resolved[ref] = ""
				}
				in = emptyStringFn(key, in, v)
				continue
			}

			if recording {
				resolved[ref] = val
			}
			in = strings.ReplaceAll(in, v, val)

		default:

			val, ok := vals[key]
			if ok {
				valStr := valToStr(val)
				operatorURL := label == metaLabel && isAbsoluteHTTPURL(valStr)
				if escape && !operatorURL {
					valStr = url.QueryEscape(valStr)
				}
				in = strings.ReplaceAll(in, v, valStr)
				continue
			}

			in = emptyStringFn(key, in, v)
		}
	}

	return in
}

// isAbsoluteHTTPURL reports whether s is an absolute http or https URL with a
// host. replaceVariables inserts such a value unescaped only when it comes
// from session metadata, which the operator sets, so that metadata can route a
// request to a full upstream URL. Request context values are always escaped,
// because a client can control them.
func isAbsoluteHTTPURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func valToStr(v interface{}) string {
	s := ""
	switch x := v.(type) {
	case string:
		s = x
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		s = strconv.Itoa(x)
	case int64:
		s = strconv.FormatInt(x, 10)
	case []string:
		s = strings.Join(x, ",")
		// Remove empty start
		s = strings.TrimPrefix(s, ",")
	case url.Values:
		i := 0
		for key, v := range x {
			s += key + ":" + strings.Join(v, ",")
			if i < len(x)-1 {
				s += ";"
			}
			i++
		}
	case []interface{}:
		tmpSlice := make([]string, 0, len(x))
		for _, val := range x {
			if rec := valToStr(val); rec != "" {
				tmpSlice = append(tmpSlice, url.QueryEscape(rec))
			}
		}
		s = strings.Join(tmpSlice, ",")
	default:
		log.Error("Context variable type is not supported: ", reflect.TypeOf(v))
	}
	return s
}

// URLRewriteMiddleware Will rewrite an inbund URL to a matching outbound one, it can also handle dynamic variable substitution
type URLRewriteMiddleware struct {
	*BaseMiddleware
}

func (m *URLRewriteMiddleware) Name() string {
	return "URLRewriteMiddleware"
}

// InitTriggerRx will go over all defined URLRewrite triggers and initialize them. It
// will skip disabled triggers, returning true if at least one trigger is enabled.
func (m *URLRewriteMiddleware) InitTriggerRx() (enabled bool) {
	// Generate regexp for each special match parameter
	for verKey := range m.Spec.VersionData.Versions {
		for pathKey := range m.Spec.VersionData.Versions[verKey].ExtendedPaths.URLRewrite {
			rewrite := m.Spec.VersionData.Versions[verKey].ExtendedPaths.URLRewrite[pathKey]

			if rewrite.Disabled {
				continue
			}

			enabled = true

			for trKey := range rewrite.Triggers {
				tr := rewrite.Triggers[trKey]

				for key, h := range tr.Options.HeaderMatches {
					h.Init()
					tr.Options.HeaderMatches[key] = h
				}
				for key, q := range tr.Options.QueryValMatches {
					q.Init()
					tr.Options.QueryValMatches[key] = q
				}
				for key, h := range tr.Options.SessionMetaMatches {
					h.Init()
					tr.Options.SessionMetaMatches[key] = h
				}
				for key, h := range tr.Options.RequestContextMatches {
					h.Init()
					tr.Options.RequestContextMatches[key] = h
				}
				for key, h := range tr.Options.PathPartMatches {
					h.Init()
					tr.Options.PathPartMatches[key] = h
				}
				if tr.Options.PayloadMatches.MatchPattern != "" {
					tr.Options.PayloadMatches.Init()
				}

				rewrite.Triggers[trKey] = tr
			}

			m.Spec.VersionData.Versions[verKey].ExtendedPaths.URLRewrite[pathKey] = rewrite
		}
	}

	return
}

func (m *URLRewriteMiddleware) EnabledForSpec() bool {
	if m.InitTriggerRx() {
		m.Spec.URLRewriteEnabled = true
		return true
	}
	return false
}

func (m *URLRewriteMiddleware) CheckHostRewrite(oldPath, newTarget string, r *http.Request) error {
	oldAsURL, errParseOld := url.Parse(oldPath)
	if errParseOld != nil {
		return errParseOld
	}

	newAsURL, errParseNew := url.Parse(newTarget)
	if errParseNew != nil {
		return errParseNew
	}

	if shouldRewriteHost(oldAsURL, newAsURL) {
		log.Debug("Detected a host rewrite in pattern!")
		setCtxValue(r, ctx.RetainHost, true)
	}

	return nil
}

func shouldRewriteHost(oldURL, newURL *url.URL) bool {
	if newURL.Scheme == "" {
		return false
	}

	if newURL.Scheme == LoopScheme {
		return false
	}

	if oldURL.Host == newURL.Host {
		return false
	}

	return true
}

const LoopScheme = "tyk"

var NonAlphaNumRE = regexp.MustCompile("[^A-Za-z0-9]+")
var LoopHostRE = regexp.MustCompile("tyk://([^/]+)")

func replaceNonAlphaNumeric(in string) string {
	return NonAlphaNumRE.ReplaceAllString(in, "-")
}

func LoopingUrl(host string) string {
	return LoopScheme + "://" + replaceNonAlphaNumeric(host)
}

// ProcessRequest will run any checks on the request on the way through the system, return an error to have the chain fail
func (m *URLRewriteMiddleware) ProcessRequest(w http.ResponseWriter, r *http.Request, _ interface{}) (error, int) {
	vInfo, _ := m.Spec.Version(r)
	found, meta := m.Spec.CheckSpecMatchesStatus(r, m.Spec.RxPaths[vInfo.Name], URLRewrite)

	if !found {
		return nil, http.StatusOK
	}

	//Used for looping feature
	//To get host and query parameters
	ctxSetOrigRequestURL(r, r.URL)

	log.Debug("Rewriter active")
	umeta := meta.(*apidef.URLRewriteMeta)
	log.Debug(r.URL)
	oldPath := r.URL.String()

	p, template, err := m.Gw.rewriteTarget(umeta, r)
	if errors.Is(err, errRewriteHostFromRequest) {
		m.Logger().WithField("path", umeta.Path).Warning("URL rewrite blocked: ", err)
		return err, http.StatusBadRequest
	}
	if err != nil {
		log.Error(err)
		return err, http.StatusInternalServerError
	}

	// During looping target can be API name
	// Need make it compatible with URL parser
	if strings.HasPrefix(p, LoopScheme) {
		p = LoopHostRE.ReplaceAllStringFunc(p, func(match string) string {
			host := strings.TrimPrefix(match, LoopScheme+"://")
			return LoopingUrl(host)
		})
	}

	if err = m.CheckHostRewrite(oldPath, p, r); err != nil {
		log.WithError(err).WithField("from", oldPath).WithField("to", p).Error("Checking Host rewrite: error parsing URL")
	}

	newURL, err := url.Parse(p)
	if err != nil {
		log.Error("URL Rewrite failed, could not parse: ", p)
	} else {
		if newURL.Scheme == LoopScheme {
			newURL.RawQuery = loopControlsFromTemplate(template, newURL.RawQuery)
		}

		//Setting new path here breaks request middleware
		//New path is set in DummyProxyHandler/Cache middleware
		ctxSetURLRewriteTarget(r, newURL)
	}
	return nil, http.StatusOK
}

// forceContextData ensures the request carries a context data map. The trigger
// checks below write their captured matches into it, so it must not be nil.
func forceContextData(r *http.Request) {
	if ctxGetData(r) == nil {
		ctxSetData(r, make(map[string]interface{}))
	}
}

// triggerOptionCheck is one configured group of trigger options, paired with
// the check that decides whether the request satisfies it.
type triggerOptionCheck struct {
	configured bool
	check      func() bool
}

// triggerOptionChecks returns the option groups of a trigger, in evaluation
// order.
func triggerOptionChecks(r *http.Request, options apidef.RoutingTriggerOptions, checkAny bool, triggernum int) []triggerOptionCheck {
	return []triggerOptionCheck{
		{
			configured: len(options.HeaderMatches) > 0,
			check:      func() bool { return checkHeaderTrigger(r, options.HeaderMatches, checkAny, triggernum) },
		},
		{
			configured: len(options.QueryValMatches) > 0,
			check:      func() bool { return checkQueryString(r, options.QueryValMatches, checkAny, triggernum) },
		},
		{
			configured: len(options.PathPartMatches) > 0,
			check:      func() bool { return checkPathParts(r, options.PathPartMatches, checkAny, triggernum) },
		},
		{
			// A request without a session can never satisfy these, but they
			// still count towards the total so an "all" trigger won't fire.
			configured: len(options.SessionMetaMatches) > 0,
			check: func() bool {
				session := ctxGetSession(r)
				return session != nil && checkSessionTrigger(r, session, options.SessionMetaMatches, checkAny, triggernum)
			},
		},
		{
			configured: len(options.RequestContextMatches) > 0,
			check:      func() bool { return checkContextTrigger(r, options.RequestContextMatches, checkAny, triggernum) },
		},
		{
			configured: options.PayloadMatches.MatchPattern != "",
			check:      func() bool { return checkPayload(r, options.PayloadMatches, triggernum) },
		},
	}
}

// checkTriggerOptions reports whether the request satisfies options. With
// apidef.Any a single matching option is enough and the remaining ones are not
// evaluated; otherwise every configured option has to match.
//
// Note that under "all" the remaining options are still evaluated after one
// fails. That is deliberate: the checks record their matches in the request
// context data for rewrite templates to reference, so skipping them would change
// what a rewrite can interpolate.
//
// triggernum namespaces the matches this records in the request context data,
// which callers can reference as $tyk_context.trigger-<triggernum>-<name>.
// Callers must have run forceContextData on the request first.
func checkTriggerOptions(r *http.Request, options apidef.RoutingTriggerOptions, on apidef.RoutingTriggerOnType, triggernum int) bool {
	checkAny := on == apidef.Any

	// total counts the configured options, setCount the ones that matched.
	total, setCount := 0, 0

	for _, option := range triggerOptionChecks(r, options, checkAny, triggernum) {
		if !option.configured {
			continue
		}

		total++

		if option.check() {
			if checkAny {
				return true
			}

			setCount++
		}
	}

	if checkAny {
		return false
	}

	return total == setCount
}

func checkHeaderTrigger(r *http.Request, options map[string]apidef.StringRegexMap, any bool, triggernum int) bool {
	contextData := ctxGetData(r)
	fCount := 0
	matchedOptions := 0
	for mh, mr := range options {
		mhCN := textproto.CanonicalMIMEHeaderKey(mh)
		vals, ok := r.Header[mhCN]
		if ok {
			optionMatched := false
			for i, v := range vals {
				matched, match := mr.FindStringSubmatch(v)
				if matched {
					addMatchToContextData(contextData, match, triggernum, mhCN, i)
					fCount++
					optionMatched = true
				}
			}
			if optionMatched {
				matchedOptions++
			}
		}
	}

	if fCount > 0 {
		ctxSetData(r, contextData)
		if any {
			return true
		}

		// apidef.All requires every configured option to match. Count distinct
		// matched options, not matching values: a single header with several
		// values must not satisfy the threshold on its own while other options
		// never matched.
		return matchedOptions == len(options)
	}

	return false
}

func checkQueryString(r *http.Request, options map[string]apidef.StringRegexMap, any bool, triggernum int) bool {
	contextData := ctxGetData(r)
	fCount := 0
	matchedOptions := 0
	for mv, mr := range options {
		qvals := r.URL.Query()
		vals, ok := qvals[mv]
		if ok {
			optionMatched := false
			for i, v := range vals {
				matched, match := mr.FindStringSubmatch(v)
				if matched {
					addMatchToContextData(contextData, match, triggernum, mv, i)
					fCount++
					optionMatched = true
				}
			}
			if optionMatched {
				matchedOptions++
			}
		}
	}

	if fCount > 0 {
		ctxSetData(r, contextData)
		if any {
			return true
		}

		// apidef.All requires every configured option to match. Count distinct
		// matched options, not matching values: a single query parameter with
		// several values must not satisfy the threshold on its own while other
		// options never matched.
		return matchedOptions == len(options)
	}

	return false
}

func checkPathParts(r *http.Request, options map[string]apidef.StringRegexMap, any bool, triggernum int) bool {
	contextData := ctxGetData(r)
	fCount := 0
	matchedOptions := 0
	for mv, mr := range options {
		pathParts := strings.Split(r.URL.Path, "/")

		optionMatched := false
		for _, part := range pathParts {
			matched, match := mr.FindStringSubmatch(part)
			if matched {
				addMatchToContextData(contextData, match, triggernum, mv, fCount)
				fCount++
				optionMatched = true
			}
		}
		if optionMatched {
			matchedOptions++
		}
	}

	if fCount > 0 {
		ctxSetData(r, contextData)
		if any {
			return true
		}

		// apidef.All requires every configured option to match. Count distinct
		// matched options, not matching path segments: a single option matching
		// several segments must not satisfy the threshold on its own while other
		// options never matched.
		return matchedOptions == len(options)
	}

	return false
}

func checkSessionTrigger(r *http.Request, sess *user.SessionState, options map[string]apidef.StringRegexMap, any bool, triggernum int) bool {
	contextData := ctxGetData(r)
	fCount := 0
	for mh, mr := range options {
		rawVal, ok := sess.MetaData[mh]
		if ok {
			val, valOk := rawVal.(string)
			if valOk {
				matched, match := mr.FindStringSubmatch(val)
				if matched {
					addMatchToContextData(contextData, match, triggernum, mh)
					fCount++
				}
			}
		}
	}

	if fCount > 0 {
		ctxSetData(r, contextData)
		if any {
			return true
		}

		return len(options) <= fCount
	}

	return false
}

func checkContextTrigger(r *http.Request, options map[string]apidef.StringRegexMap, any bool, triggernum int) bool {
	contextData := ctxGetData(r)
	fCount := 0

	for mh, mr := range options {
		rawVal, ok := contextData[mh]

		if ok {
			val, valOk := rawVal.(string)
			if valOk {
				matched, match := mr.FindStringSubmatch(val)
				if matched {
					addMatchToContextData(contextData, match, triggernum, mh)
					fCount++
				}
			}
		}
	}

	if fCount > 0 {
		ctxSetData(r, contextData)
		if any {
			return true
		}

		return len(options) <= fCount
	}

	return false
}

func checkPayload(r *http.Request, options apidef.StringRegexMap, triggernum int) bool {
	contextData := ctxGetData(r)

	nopCloseRequestBody(r)
	// Read the entire request body
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		log.WithError(err).Error("error reading request body")
		return false
	}
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	// Perform regex matching on the request body
	matched, matches := options.FindAllStringSubmatch(string(bodyBytes), -1)

	if matched {
		kn := buildTriggerKey(triggernum, "payload")

		if len(matches) == 0 {
			// If there are no matches, simply return true
			return true
		}

		// Store the first match in the context data
		contextData[kn] = matches[0][0]

		// Iterate over all matches and add them to the context data
		for i, match := range matches {
			if len(match) > 0 {
				addMatchToContextData(contextData, match, triggernum, "payload", i)
			}
		}

		// Update the context data with the modified map
		ctxSetData(r, contextData)
		return true
	}

	return false
}

func addMatchToContextData(cd map[string]interface{}, match []string, trNum int, trName string, indices ...int) {
	kn := buildTriggerKey(trNum, trName, indices...)
	if len(match) == 0 {
		return
	}

	cd[kn] = match[0]

	if len(match) > 1 {
		addGroupsToContextData(cd, kn, match[1:])
	}
}

func buildTriggerKey(num int, name string, indices ...int) string {
	parts := []string{triggerKeyPrefix, strconv.Itoa(num), name}

	if len(indices) > 0 {
		for _, index := range indices {
			parts = append(parts, strconv.Itoa(index))
		}
	}

	return strings.Join(parts, triggerKeySep)
}

func addGroupsToContextData(cd map[string]interface{}, keyPrefix string, groups []string) {
	for i, g := range groups {
		k := strings.Join([]string{keyPrefix, strconv.Itoa(i)}, triggerKeySep)
		cd[k] = g
	}
}
