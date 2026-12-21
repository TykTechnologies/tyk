package gateway

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

// loadEmployeesClassicAPI loads a Tyk Classic API whose listen path is a text
// prefix of its own endpoint paths, as reported in TT-18822.
func loadEmployeesClassicAPI(ts *Test, versionGen func(v *apidef.VersionInfo)) *APISpec {
	return ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.Proxy.ListenPath = "/employees"
		spec.Proxy.StripListenPath = true
		spec.UseKeylessAccess = true
		UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
			v.UseExtendedPaths = true
			versionGen(v)
		})
	})[0]
}

func employeesAllowList(v *apidef.VersionInfo) {
	v.ExtendedPaths.WhiteList = []apidef.EndPointMeta{
		{Path: "/employees/static", Method: http.MethodGet},
		{Path: "/employees/{id}", Method: http.MethodGet},
	}
}

func TestClassicAllowList_ListenPathPrefixOfEndpoints(t *testing.T) {
	t.Run("endpoints match only the path proxied upstream", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		loadEmployeesClassicAPI(ts, employeesAllowList)

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
			{Path: "/employees/employees/123", Code: http.StatusOK, BodyMatch: `"Url":"/employees/123"`},
			{Path: "/employees/static", Code: http.StatusForbidden},
			{Path: "/employees/qzxjklmwvbnpfgh", Code: http.StatusForbidden},
			{Path: "/employees/foo/bar", Code: http.StatusForbidden},
		}...)
	})

	t.Run("exact path matching rejects extra segments for parameterised endpoints", func(t *testing.T) {
		ts := StartTest(func(globalConf *config.Config) {
			globalConf.HttpServerOptions.EnablePathPrefixMatching = true
			globalConf.HttpServerOptions.EnablePathSuffixMatching = true
		})
		defer ts.Close()

		loadEmployeesClassicAPI(ts, employeesAllowList)

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/employees/123", Code: http.StatusOK, BodyMatch: `"Url":"/employees/123"`},
			{Path: "/employees/employees/123/extra", Code: http.StatusForbidden},
			{Path: "/employees/static", Code: http.StatusForbidden},
			{Path: "/employees/qzxjklmwvbnpfgh", Code: http.StatusForbidden},
		}...)
	})

	t.Run("allow_unsafe_listen_path_matching restores the full URL fallback", func(t *testing.T) {
		ts := StartTest(func(globalConf *config.Config) {
			globalConf.AllowUnsafeListenPathMatching = true
		})
		defer ts.Close()

		loadEmployeesClassicAPI(ts, employeesAllowList)

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
			{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/static"`},
			{Path: "/employees/hello_world", Code: http.StatusOK, BodyMatch: `"Url":"/hello_world"`},
			{Path: "/employees/foo/bar", Code: http.StatusOK, BodyMatch: `"Url":"/foo/bar"`},
		}...)
	})
}

// TestClassicAllowList_ListenPathNotStripped checks that an endpoint declared
// with the listen path still matches when the listen path is not stripped. Such
// APIs keep the legacy matching, which also matches the path with the listen
// path stripped.
func TestClassicAllowList_ListenPathNotStripped(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.Proxy.ListenPath = "/employees"
		spec.Proxy.StripListenPath = false
		spec.UseKeylessAccess = true
		UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
			v.UseExtendedPaths = true
			employeesAllowList(v)
		})
	})

	_, _ = ts.Run(t, []test.TestCase{
		{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
		{Path: "/employees/123", Code: http.StatusOK, BodyMatch: `"Url":"/employees/123"`},
	}...)
}

// TestClassicBlockList_ListenPathPrefixOfEndpoints checks that dropping the
// full URL fallback does not let requests through a block list: a block list
// entry that includes the listen path keeps blocking the full request path.
func TestClassicBlockList_ListenPathPrefixOfEndpoints(t *testing.T) {
	for _, allowUnsafe := range []bool{false, true} {
		t.Run("allow_unsafe_listen_path_matching="+strconv.FormatBool(allowUnsafe), func(t *testing.T) {
			ts := StartTest(func(globalConf *config.Config) {
				globalConf.AllowUnsafeListenPathMatching = allowUnsafe
			})
			defer ts.Close()

			loadEmployeesClassicAPI(ts, func(v *apidef.VersionInfo) {
				v.ExtendedPaths.BlackList = []apidef.EndPointMeta{
					{Path: "/employees/admin", Method: http.MethodGet},
				}
			})

			_, _ = ts.Run(t, []test.TestCase{
				{Path: "/employees/admin", Code: http.StatusForbidden},
				{Path: "/employees/employees/admin", Code: http.StatusForbidden},
				{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/static"`},
			}...)
		})
	}
}

// TestClassicIgnoreAuthentication_ListenPathPrefixOfEndpoints checks that an
// ignore authentication entry that includes the listen path no longer skips
// authentication for the full request path, as the upstream then receives a
// different, undeclared path. allow_unsafe_listen_path_matching restores the
// legacy matching.
func TestClassicIgnoreAuthentication_ListenPathPrefixOfEndpoints(t *testing.T) {
	testCases := map[bool][]test.TestCase{
		false: {
			{Path: "/employees/static", Code: http.StatusUnauthorized},
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
		},
		true: {
			{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/static"`},
			{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
		},
	}

	for _, allowUnsafe := range []bool{false, true} {
		t.Run("allow_unsafe_listen_path_matching="+strconv.FormatBool(allowUnsafe), func(t *testing.T) {
			ts := StartTest(func(globalConf *config.Config) {
				globalConf.AllowUnsafeListenPathMatching = allowUnsafe
			})
			defer ts.Close()

			ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
				spec.Proxy.ListenPath = "/employees"
				spec.Proxy.StripListenPath = true
				spec.UseKeylessAccess = false
				UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
					v.UseExtendedPaths = true
					v.ExtendedPaths.Ignored = []apidef.EndPointMeta{
						{Path: "/employees/static", Method: http.MethodGet},
					}
				})
			})

			_, _ = ts.Run(t, testCases[allowUnsafe]...)
		})
	}
}

// TestClassicEndpointMiddleware_ListenPathPrefixOfEndpoints pins the legacy
// matching of Tyk Classic endpoint-level middleware matched through
// getMatchPathAndMethod: TT-18822 only changes allow list and ignore
// authentication entries, so other middleware must match exactly as before,
// with and without allow_unsafe_listen_path_matching.
func TestClassicEndpointMiddleware_ListenPathPrefixOfEndpoints(t *testing.T) {
	transformHeader := func(path string) func(v *apidef.VersionInfo) {
		return func(v *apidef.VersionInfo) {
			v.ExtendedPaths.TransformHeader = []apidef.HeaderInjectionMeta{{
				Path:       path,
				Method:     http.MethodGet,
				AddHeaders: map[string]string{"X-Matched": "yes"},
			}}
		}
	}

	for _, allowUnsafe := range []bool{false, true} {
		t.Run("allow_unsafe_listen_path_matching="+strconv.FormatBool(allowUnsafe), func(t *testing.T) {
			t.Run("endpoint that includes the listen path", func(t *testing.T) {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.AllowUnsafeListenPathMatching = allowUnsafe
				})
				defer ts.Close()

				loadEmployeesClassicAPI(ts, transformHeader("/employees/static"))

				_, _ = ts.Run(t, []test.TestCase{
					{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"X-Matched":"yes"`},
					{Path: "/employees/static", Code: http.StatusOK, BodyNotMatch: `X-Matched`},
				}...)
			})

			// The listen path is stripped before matching even when it is not
			// stripped upstream, so an endpoint that includes it does not match.
			t.Run("endpoint that includes the listen path, listen path not stripped", func(t *testing.T) {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.AllowUnsafeListenPathMatching = allowUnsafe
				})
				defer ts.Close()

				ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
					spec.Proxy.ListenPath = "/employees"
					spec.Proxy.StripListenPath = false
					spec.UseKeylessAccess = true
					UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
						v.UseExtendedPaths = true
						transformHeader("/employees/static")(v)
					})
				})

				_, _ = ts.Run(t, []test.TestCase{
					{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`, BodyNotMatch: `X-Matched`},
				}...)
			})

			// The listen path is stripped twice, so a prefix entry matches the
			// path with the listen path removed from the upstream path too.
			t.Run("prefix matching strips the listen path twice", func(t *testing.T) {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.AllowUnsafeListenPathMatching = allowUnsafe
					globalConf.HttpServerOptions.EnablePathPrefixMatching = true
				})
				defer ts.Close()

				loadEmployeesClassicAPI(ts, transformHeader("/static"))

				_, _ = ts.Run(t, []test.TestCase{
					{Path: "/employees/static", Code: http.StatusOK, BodyMatch: `"X-Matched":"yes"`},
					{Path: "/employees/employees/static", Code: http.StatusOK, BodyMatch: `"X-Matched":"yes"`},
				}...)
			})
		})
	}
}

// TestGranularAccess_ListenPathPrefixOfAllowedURLs pins per-key path based
// permissions (allowed_urls) on a Tyk Classic API: TT-18822 does not change
// them, so with prefix matching they still also match the full request path,
// regardless of allow_unsafe_listen_path_matching.
func TestGranularAccess_ListenPathPrefixOfAllowedURLs(t *testing.T) {
	setup := func(t *testing.T, conf func(*config.Config), allowedURL string) (*Test, map[string]string) {
		t.Helper()

		ts := StartTest(conf)
		t.Cleanup(ts.Close)

		api := ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.Proxy.ListenPath = "/employees"
			spec.Proxy.StripListenPath = true
			spec.UseKeylessAccess = false
		})[0]

		_, key := ts.CreateSession(func(s *user.SessionState) {
			s.AccessRights = map[string]user.AccessDefinition{
				api.APIID: {
					APIID:       api.APIID,
					APIName:     api.Name,
					AllowedURLs: []user.AccessSpec{{URL: allowedURL, Methods: []string{http.MethodGet}}},
				},
			}
		})

		return ts, map[string]string{header.Authorization: key}
	}

	for _, allowUnsafe := range []bool{false, true} {
		t.Run("prefix matching, allow_unsafe_listen_path_matching="+strconv.FormatBool(allowUnsafe), func(t *testing.T) {
			ts, headers := setup(t, func(c *config.Config) {
				c.HttpServerOptions.EnablePathPrefixMatching = true
				c.AllowUnsafeListenPathMatching = allowUnsafe
			}, "^/employees/static")

			_, _ = ts.Run(t, []test.TestCase{
				{Path: "/employees/employees/static", Headers: headers, Code: http.StatusOK, BodyMatch: `"Url":"/employees/static"`},
				{Path: "/employees/static", Headers: headers, Code: http.StatusOK, BodyMatch: `"Url":"/static"`},
				{Path: "/employees/other", Headers: headers, Code: http.StatusForbidden},
			}...)
		})
	}

	t.Run("wildcard matching keeps matching the full request path", func(t *testing.T) {
		ts, headers := setup(t, nil, "/employees/static$")

		_, _ = ts.Run(t, []test.TestCase{
			{Path: "/employees/static", Headers: headers, Code: http.StatusOK, BodyMatch: `"Url":"/static"`},
			{Path: "/employees/other", Headers: headers, Code: http.StatusForbidden},
		}...)
	})
}

// TestClassicAllowList_URLVersioning checks that matching the allow list only
// against the path proxied upstream keeps Tyk Classic URL versioning working,
// with and without strip_versioning_data.
func TestClassicAllowList_URLVersioning(t *testing.T) {
	for _, stripVersion := range []bool{false, true} {
		t.Run("strip_versioning_data="+strconv.FormatBool(stripVersion), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			upstreamPath := "/v1/users"
			if stripVersion {
				upstreamPath = "/users"
			}

			ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
				spec.Proxy.ListenPath = "/lp"
				spec.Proxy.StripListenPath = true
				spec.UseKeylessAccess = true
				spec.VersionData.NotVersioned = false
				spec.VersionDefinition.Location = apidef.URLLocation
				spec.VersionDefinition.StripVersioningData = stripVersion
				spec.VersionData.Versions = map[string]apidef.VersionInfo{
					"v1": {
						Name:             "v1",
						UseExtendedPaths: true,
						ExtendedPaths: apidef.ExtendedPathsSet{
							WhiteList: []apidef.EndPointMeta{{Path: "/users", Method: http.MethodGet}},
						},
					},
				}
			})

			_, _ = ts.Run(t, []test.TestCase{
				{Path: "/lp/v1/users", Code: http.StatusOK, BodyMatch: `"Url":"` + upstreamPath + `"`},
				{Path: "/lp/v1/other", Code: http.StatusForbidden},
			}...)
		})
	}
}

// TestClassicAllowList_VersioningPrefixMatching checks that a Tyk Classic
// allow list entry does not match a path with an extra leading segment when
// strip_versioning_data is on. VersionCheck has already removed a URL version
// segment before the allow list runs, and header or query versioning puts no
// version in the path, so stripping a "version" segment again would approve
// /admin/users for /users and proxy /admin/users upstream.
func TestClassicAllowList_VersioningPrefixMatching(t *testing.T) {
	const versionKey = "x-api-version"

	testCases := []struct {
		location string
		path     func(path string) string
		headers  map[string]string
	}{
		{
			location: apidef.URLLocation,
			path:     func(path string) string { return "/lp/v1" + path },
		},
		{
			location: apidef.HeaderLocation,
			path:     func(path string) string { return "/lp" + path },
			headers:  map[string]string{versionKey: "v1"},
		},
		{
			location: apidef.URLParamLocation,
			path:     func(path string) string { return "/lp" + path + "?" + versionKey + "=v1" },
		},
	}

	for _, tc := range testCases {
		t.Run("location="+tc.location, func(t *testing.T) {
			ts := StartTest(func(globalConf *config.Config) {
				globalConf.HttpServerOptions.EnablePathPrefixMatching = true
			})
			defer ts.Close()

			ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
				spec.Proxy.ListenPath = "/lp"
				spec.Proxy.StripListenPath = true
				spec.UseKeylessAccess = true
				spec.VersionData.NotVersioned = false
				spec.VersionDefinition.Location = tc.location
				spec.VersionDefinition.Key = versionKey
				spec.VersionDefinition.StripVersioningData = true
				spec.VersionData.Versions = map[string]apidef.VersionInfo{
					"v1": {
						Name:             "v1",
						UseExtendedPaths: true,
						ExtendedPaths: apidef.ExtendedPathsSet{
							WhiteList: []apidef.EndPointMeta{{Path: "/users", Method: http.MethodGet}},
						},
					},
				}
			})

			_, _ = ts.Run(t, []test.TestCase{
				{Path: tc.path("/users"), Headers: tc.headers, Code: http.StatusOK, BodyMatch: `"Url":"/users`},
				{Path: tc.path("/admin/users"), Headers: tc.headers, Code: http.StatusForbidden},
			}...)
		})
	}
}
