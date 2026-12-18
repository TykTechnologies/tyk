package gateway

import (
	"net/http"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/regexp"
	"github.com/TykTechnologies/tyk/test"
)

func buildOASAPIWithPaths(listenPath string, strip bool, ops oas.Operations, paths map[string]*openapi3.PathItem) *APISpec {
	p := openapi3.NewPaths()
	for k, v := range paths {
		p.Set(k, v)
	}

	spec := BuildOASAPI(func(oasDef *oas.OAS) {
		oasDef.Paths = p
		ext := oasDef.GetTykExtension()
		ext.Info.State.Active = true
		ext.Server.ListenPath = oas.ListenPath{Value: listenPath, Strip: strip}
		ext.Middleware = &oas.Middleware{Operations: ops}
	})[0]
	spec.UseKeylessAccess = true

	return spec
}

func integerIDOperation(id string) *openapi3.Operation {
	return &openapi3.Operation{
		OperationID: id,
		Parameters:  openapi3.Parameters{pathParam("id", &openapi3.Schema{Type: &openapi3.Types{"integer"}})},
		Responses:   oasResponse200(),
	}
}

// employeesPaths repeats the listen path /employees inside the OAS paths, as
// reported in TT-18034.
func employeesPaths() map[string]*openapi3.PathItem {
	return map[string]*openapi3.PathItem{
		"/employees/static": {Get: &openapi3.Operation{OperationID: "getStatic", Responses: oasResponse200()}},
		"/employees/{id}":   {Get: integerIDOperation("getById")},
	}
}

func usersPaths() map[string]*openapi3.PathItem {
	return map[string]*openapi3.PathItem{"/users/{id}": {Get: integerIDOperation("getUser")}}
}

func allowAndValidate() *oas.Operation {
	return &oas.Operation{
		Allow:           &oas.Allowance{Enabled: true},
		ValidateRequest: &oas.ValidateRequest{Enabled: true, ErrorResponseCode: http.StatusUnprocessableEntity},
	}
}

func buildEmployeesOASAPI(strip bool) *APISpec {
	return buildOASAPIWithPaths("/employees", strip, oas.Operations{
		"getStatic": allowAndValidate(),
		"getById":   allowAndValidate(),
	}, employeesPaths())
}

func TestOASAllowList_ListenPathPrefixOfEndpoints(t *testing.T) {
	t.Run("only the declared operation is forwarded", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildEmployeesOASAPI(true))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
			{Path: "/employees/employees/123", Code: http.StatusOK, BodyMatch: `"Url":"/employees/123"`},
			{Path: "/employees/employees/abc", Code: http.StatusUnprocessableEntity},
			{Path: "/employees/static", Code: http.StatusForbidden},
			{Path: "/employees/hello_world", Code: http.StatusForbidden},
			{Path: "/employees/foo/bar", Code: http.StatusForbidden},
			{Path: "/employees/anything/employees/static", Code: http.StatusForbidden},
			{Path: "/employees/employees/static/extra", Code: http.StatusForbidden},
			{Path: "/employees/employees/123/extra", Code: http.StatusForbidden},
		}...)
	})

	t.Run("allow_unsafe_listen_path_matching restores the full URL fallback", func(t *testing.T) {
		ts := StartTest(func(globalConf *config.Config) {
			globalConf.AllowUnsafeListenPathMatching = true
		})
		defer ts.Close()

		ts.Gw.LoadAPI(buildEmployeesOASAPI(true))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
			{Path: "/employees/employees/abc", Code: http.StatusUnprocessableEntity},
			{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/static"`},
			{Path: "/employees/hello_world", Code: http.StatusOK, BodyMatch: `"Url":"/hello_world"`},
			{Path: "/employees/foo/bar", Code: http.StatusOK, BodyMatch: `"Url":"/foo/bar"`},
			{Path: "/employees/anything/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/anything/employees/static"`},
		}...)
	})

	t.Run("strip_listen_path false matches the path relative to the listen path", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildEmployeesOASAPI(false))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/employees/static"`},
			{Path: "/employees/static", Code: http.StatusForbidden},
		}...)
	})
}

func TestOASAllowList_DeclaredOperationOnly(t *testing.T) {
	t.Run("parameters declared on the path item", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildOASAPIWithPaths("/api", true, oas.Operations{
			"getUser": {Allow: &oas.Allowance{Enabled: true}},
		}, map[string]*openapi3.PathItem{"/users/{id}": {
			Parameters: openapi3.Parameters{pathParam("id", &openapi3.Schema{Type: &openapi3.Types{"integer"}})},
			Get:        &openapi3.Operation{OperationID: "getUser", Responses: oasResponse200()},
		}}))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/api/users/123", Code: http.StatusOK, BodyMatch: `"Url":"/users/123"`},
			{Path: "/api/users/abc", Code: http.StatusForbidden},
		}...)
	})

	t.Run("encoded slash inside a parameter value", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildOASAPIWithPaths("/api", true, oas.Operations{
			"getFile": {Allow: &oas.Allowance{Enabled: true}},
		}, map[string]*openapi3.PathItem{"/files/{name}": {Get: &openapi3.Operation{
			OperationID: "getFile",
			Parameters:  openapi3.Parameters{pathParam("name", &openapi3.Schema{Type: &openapi3.Types{"string"}})},
			Responses:   oasResponse200(),
		}}}))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/api/files/a%2Fb", Code: http.StatusOK},
			{Path: "/api/files/a/b", Code: http.StatusForbidden},
		}...)
	})

	t.Run("non-ASCII listen path and literal path", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildOASAPIWithPaths("/café", true, oas.Operations{
			"menu":    {Allow: &oas.Allowance{Enabled: true}},
			"getUser": {Allow: &oas.Allowance{Enabled: true}},
		}, map[string]*openapi3.PathItem{
			"/menú":       {Get: &openapi3.Operation{OperationID: "menu", Responses: oasResponse200()}},
			"/users/{id}": {Get: integerIDOperation("getUser")},
		}))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/caf%C3%A9/men%C3%BA", Code: http.StatusOK},
			{Path: "/caf%C3%A9/users/1", Code: http.StatusOK, BodyMatch: `"Url":"/users/1"`},
			{Path: "/caf%C3%A9/users/abc", Code: http.StatusForbidden},
		}...)
	})

	t.Run("wildcard template", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildOASAPIWithPaths("/api", true, oas.Operations{
			"files": {Allow: &oas.Allowance{Enabled: true}},
		}, map[string]*openapi3.PathItem{"/files/*": {Get: &openapi3.Operation{OperationID: "files", Responses: oasResponse200()}}}))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/api/files/a/b", Code: http.StatusOK, BodyMatch: `"Url":"/files/a/b"`},
			{Path: "/api/other", Code: http.StatusForbidden},
		}...)
	})

	t.Run("allow list alone enforces path parameter schemas", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildOASAPIWithPaths("/employees", true, oas.Operations{
			"getUser": {Allow: &oas.Allowance{Enabled: true}},
		}, usersPaths()))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/users/123", Code: http.StatusOK, BodyMatch: `"Url":"/users/123"`},
			{Path: "/employees/users/abc", Code: http.StatusForbidden},
			{Path: "/employees/users/123/extra", Code: http.StatusForbidden},
		}...)
	})

	t.Run("paths relative to the listen path", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildOASAPIWithPaths("/api", true, oas.Operations{
			"getUser": allowAndValidate(),
		}, usersPaths()))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/api/users/123", Code: http.StatusOK, BodyMatch: `"Url":"/users/123"`},
			{Path: "/api/users/abc", Code: http.StatusUnprocessableEntity},
			{Path: "/api/other", Code: http.StatusForbidden},
		}...)
	})

	t.Run("strip_listen_path false keeps the listen path upstream", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(buildOASAPIWithPaths("/employees", false, oas.Operations{
			"getUser": allowAndValidate(),
		}, usersPaths()))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/users/123", Code: http.StatusOK, BodyMatch: `"Url":"/employees/users/123"`},
			{Path: "/employees/users/abc", Code: http.StatusUnprocessableEntity},
			{Path: "/employees/other", Code: http.StatusForbidden},
		}...)
	})
}

// TestOASIgnoreAuthentication_ListenPathPrefixOfEndpoints: the full URL
// fallback also matched ignoreAuthentication, letting an unauthenticated
// request reach an undeclared upstream path.
func buildAuthTokenOASAPI(listenPath string, ops oas.Operations, paths map[string]*openapi3.PathItem) *APISpec {
	spec := buildOASAPIWithPaths(listenPath, true, ops, paths)
	spec.UseKeylessAccess = false
	spec.UseStandardAuth = true
	spec.AuthConfigs = map[string]apidef.AuthConfig{apidef.AuthTokenType: {AuthHeaderName: "Authorization"}}
	return spec
}

func TestOASIgnoreAuthentication_ListenPathPrefixOfEndpoints(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.LoadAPI(buildAuthTokenOASAPI("/employees", oas.Operations{
		"getStatic": {IgnoreAuthentication: &oas.Allowance{Enabled: true}},
	}, employeesPaths()))

	_, _ = ts.Run(t, []test.TestCase{
		{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
		{Path: "/employees/static", Code: http.StatusUnauthorized},
		{Path: "/employees/employees/static/extra", Code: http.StatusUnauthorized},
	}...)
}

func TestOASIgnoreAuthentication_InvalidParameterWithValidateRequest(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.LoadAPI(buildAuthTokenOASAPI("/api", oas.Operations{
		"getUser": {
			IgnoreAuthentication: &oas.Allowance{Enabled: true},
			ValidateRequest:      &oas.ValidateRequest{Enabled: true, ErrorResponseCode: http.StatusUnprocessableEntity},
		},
	}, usersPaths()))

	_, _ = ts.Run(t, []test.TestCase{
		{Path: "/api/users/7", Code: http.StatusOK, BodyMatch: `"Url":"/users/7"`},
		{Path: "/api/users/abc", Code: http.StatusUnauthorized},
		{Path: "/api/users/abc", Headers: map[string]string{"Authorization": "not-a-key"}, Code: http.StatusForbidden},
	}...)
}

// TestOASBlockList_ListenPathPrefixOfEndpoints: a block entry keeps matching
// the full URL, so the listen-path-only form stays blocked.
// TestOASDenyingEntries_ListenPathPrefixOfEndpoints checks that block and
// internal entries still deny the listen-path-only form in both matchers.
func TestOASDenyingEntries_ListenPathPrefixOfEndpoints(t *testing.T) {
	denying := map[string]*oas.Operation{
		"block":    {Block: &oas.Allowance{Enabled: true}},
		"internal": {Internal: &oas.Internal{Enabled: true}},
	}

	for name, op := range denying {
		for _, unsafe := range []bool{false, true} {
			t.Run(name+"/allow_unsafe_listen_path_matching="+jsonMarshalString(unsafe), func(t *testing.T) {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.AllowUnsafeListenPathMatching = unsafe
				})
				defer ts.Close()

				ts.Gw.LoadAPI(buildOASAPIWithPaths("/employees", true, oas.Operations{"getStatic": op}, employeesPaths()))

				_, _ = ts.Run(t, []test.TestCase{
					{Path: "/employees/employees/static", Code: http.StatusForbidden},
					{Path: "/employees/static", Code: http.StatusForbidden},
					{Path: "/employees/employees/123", Code: http.StatusOK, BodyMatch: `"Url":"/employees/123"`},
				}...)
			})
		}
	}
}

// TestClassicAllowList_ListenPathInEndpointPath covers a Classic endpoint path
// that includes the listen path. By default it matches only the path proxied
// upstream (TT-18822); allow_unsafe_listen_path_matching keeps the legacy
// matching, where it also matches the full request URL and the upstream
// receives the stripped path.
func TestClassicAllowList_ListenPathInEndpointPath(t *testing.T) {
	testCases := map[bool][]test.TestCase{
		false: {
			{Path: "/employees/static", Code: http.StatusForbidden},
			{Path: "/employees/hello_world", Code: http.StatusForbidden},
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
			{Path: "/employees/foo/bar", Code: http.StatusForbidden},
		},
		true: {
			{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/static"`},
			{Path: "/employees/hello_world", Code: http.StatusOK, BodyMatch: `"Url":"/hello_world"`},
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
			{Path: "/employees/foo/bar", Code: http.StatusOK, BodyMatch: `"Url":"/foo/bar"`},
		},
	}

	for _, unsafe := range []bool{false, true} {
		t.Run("allow_unsafe_listen_path_matching="+jsonMarshalString(unsafe), func(t *testing.T) {
			ts := StartTest(func(globalConf *config.Config) {
				globalConf.AllowUnsafeListenPathMatching = unsafe
			})
			defer ts.Close()

			ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
				spec.Proxy.ListenPath = "/employees"
				spec.Proxy.StripListenPath = true
				spec.UseKeylessAccess = true
				UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
					v.UseExtendedPaths = true
					v.ExtendedPaths.WhiteList = []apidef.EndPointMeta{
						{Path: "/employees/static", Method: http.MethodGet},
						{Path: "/employees/{id}", Method: http.MethodGet},
					}
				})
			})

			_, _ = ts.Run(t, testCases[unsafe]...)
		})
	}
}

func TestOASAllowList_URLVersioningKeepsVersionSegment(t *testing.T) {
	for _, strip := range []bool{false, true} {
		t.Run("stripVersioningData="+jsonMarshalString(strip), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			allowUsers := oas.Operations{"usersget": {Allow: &oas.Allowance{Enabled: true}}}
			users := map[string]*openapi3.PathItem{"/users": {Get: &openapi3.Operation{OperationID: "usersget", Responses: oasResponse200()}}}

			child := buildOASAPIWithPaths("/repro-v2/", true, allowUsers, users)
			child.APIID = "url-versioning-child"
			child.Internal = true
			child.VersionDefinition.BaseID = "url-versioning-base"

			base := buildOASAPIWithPaths("/repro/", true, allowUsers, users)
			base.APIID = "url-versioning-base"
			base.VersionDefinition = apidef.VersionDefinition{
				Enabled:             true,
				Name:                "v1",
				Default:             apidef.Self,
				Location:            apidef.URLLocation,
				Key:                 "x-api-version",
				StripVersioningData: strip,
				Versions:            map[string]string{"v2": child.APIID},
			}

			ts.Gw.LoadAPI(base, child)

			v1, v2 := `"Url":"/v1/users"`, `"Url":"/v2/users"`
			if strip {
				v1, v2 = `"Url":"/users"`, `"Url":"/users"`
			}

			_, _ = ts.Run(t, []test.TestCase{
				{Path: "/repro/v1/users", Code: http.StatusOK, BodyMatch: v1},
				{Path: "/repro/v2/users", Code: http.StatusOK, BodyMatch: v2},
				{Path: "/repro/v1/other", Code: http.StatusForbidden},
			}...)
		})
	}
}

func versionedOASAPIs(baseListenPath string, strip bool, versioning apidef.VersionDefinition, ops oas.Operations, paths map[string]*openapi3.PathItem) (base, child *APISpec) {
	child = buildOASAPIWithPaths(baseListenPath+"-v2/", strip, ops, paths)
	child.APIID = "versioned-child"
	child.Internal = true

	base = buildOASAPIWithPaths(baseListenPath+"/", strip, ops, paths)
	base.APIID = "versioned-base"
	versioning.Enabled = true
	versioning.Name = "v1"
	versioning.Default = apidef.Self
	versioning.Versions = map[string]string{"v2": child.APIID}
	base.VersionDefinition = versioning

	return base, child
}

func usersOperation() (oas.Operations, map[string]*openapi3.PathItem) {
	return oas.Operations{"usersget": {Allow: &oas.Allowance{Enabled: true}}},
		map[string]*openapi3.PathItem{"/users": {Get: &openapi3.Operation{OperationID: "usersget", Responses: oasResponse200()}}}
}

func TestOASAllowList_ChildVersionBehindUnstrippedBase(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ops, paths := usersOperation()
	ts.Gw.LoadAPI(versionedOASAPIs("/repro", false, apidef.VersionDefinition{
		Location: apidef.HeaderLocation,
		Key:      "x-api-version",
	}, ops, paths))

	v1 := map[string]string{"x-api-version": "v1"}
	v2 := map[string]string{"x-api-version": "v2"}
	_, _ = ts.Run(t, []test.TestCase{
		{Path: "/repro/users", Headers: v1, Code: http.StatusOK, BodyMatch: `"Url":"/repro/users"`},
		{Path: "/repro/users", Headers: v2, Code: http.StatusOK, BodyMatch: `"Url":"/repro/users"`},
		{Path: "/repro/other", Headers: v2, Code: http.StatusForbidden},
	}...)
}

func TestOASAllowList_StrippedVersionDoesNotDropAnotherSegment(t *testing.T) {
	ops, paths := usersOperation()

	t.Run("url", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(versionedOASAPIs("/repro", true, apidef.VersionDefinition{
			Location:            apidef.URLLocation,
			Key:                 "x-api-version",
			StripVersioningData: true,
		}, ops, paths))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/repro/v1/users", Code: http.StatusOK, BodyMatch: `"Url":"/users"`},
			{Path: "/repro/v1/admin/users", Code: http.StatusForbidden},
			{Path: "/repro/v1/v2/users", Code: http.StatusForbidden},
			{Path: "/repro/v2/users", Code: http.StatusOK, BodyMatch: `"Url":"/users"`},
			{Path: "/repro/v2/admin/users", Code: http.StatusForbidden},
		}...)
	})

	t.Run("header", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(versionedOASAPIs("/repro", true, apidef.VersionDefinition{
			Location:            apidef.HeaderLocation,
			Key:                 "x-api-version",
			StripVersioningData: true,
		}, ops, paths))

		v1 := map[string]string{"x-api-version": "v1"}
		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/repro/users", Headers: v1, Code: http.StatusOK, BodyMatch: `"Url":"/users"`},
			{Path: "/repro/admin/users", Headers: v1, Code: http.StatusForbidden},
		}...)
	})

	t.Run("url-param", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ts.Gw.LoadAPI(versionedOASAPIs("/repro", true, apidef.VersionDefinition{
			Location:            apidef.URLParamLocation,
			Key:                 "v",
			StripVersioningData: true,
		}, ops, paths))

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/repro/users?v=v1", Code: http.StatusOK, BodyMatch: `"Url":"/users"`},
			{Path: "/repro/admin/users?v=v1", Code: http.StatusForbidden},
		}...)
	})

	t.Run("ignoreAuthentication", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		public := oas.Operations{"publicget": {IgnoreAuthentication: &oas.Allowance{Enabled: true}}}
		publicPaths := map[string]*openapi3.PathItem{
			"/public": {Get: &openapi3.Operation{OperationID: "publicget", Responses: oasResponse200()}},
		}
		base, child := versionedOASAPIs("/repro", true, apidef.VersionDefinition{
			Location:            apidef.URLLocation,
			Key:                 "x-api-version",
			StripVersioningData: true,
		}, public, publicPaths)
		for _, spec := range []*APISpec{base, child} {
			spec.UseKeylessAccess = false
			spec.UseStandardAuth = true
			spec.AuthConfigs = map[string]apidef.AuthConfig{apidef.AuthTokenType: {AuthHeaderName: "Authorization"}}
		}
		ts.Gw.LoadAPI(base, child)

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/repro/v1/public", Code: http.StatusOK, BodyMatch: `"Url":"/public"`},
			{Path: "/repro/v1/admin/public", Code: http.StatusUnauthorized},
		}...)
	})
}

// A spec built outside MakeSpec keeps the legacy matching, including the
// full URL comparison, instead of panicking on the unset matcher.
func TestEndpointMatcher_SpecBuiltOutsideMakeSpecKeepsLegacyMatching(t *testing.T) {
	spec := &APISpec{APIDefinition: &apidef.APIDefinition{IsOAS: true}}
	spec.Proxy.ListenPath = "/repro/"
	urlSpec := URLSpec{spec: regexp.MustCompile("^/repro/users$")}

	if _, ok := spec.matcher().(legacyEndpointMatcher); !ok {
		t.Fatalf("matcher() = %T, want legacyEndpointMatcher", spec.matcher())
	}
	if !urlSpec.matchesPath(nil, "/repro/users", spec) {
		t.Fatal("legacy matching compares against the full URL")
	}
}
