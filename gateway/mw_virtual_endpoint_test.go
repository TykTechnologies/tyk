package gateway

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/assetloader"
	"github.com/TykTechnologies/tyk/internal/uuid"
	"github.com/TykTechnologies/tyk/pkg/osutil"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

const virtTestJS = `
function testVirtData(request, session, config) {
	var resp = {
		Body: "foobar",
		Headers: {
			"data-foo": config.config_data.foo,
			"data-bar-y": config.config_data.bar.y.toString(),
			"x-tyk-cache-action-set": "1",
			"x-tyk-cache-action-set-ttl": "10",
		},
		Code: 202
	}
	return TykJsResponse(resp, session.meta_data)
}
`

var (
	proxyOnErrorEnabled = true
	keylessAuthEnabled  = true
	cacheEnabled        = true

	proxyOnErrorDisabled = false
	keylessAuthDisabled  = false
	cacheDisabled        = false
)

func (ts *Test) testPrepareVirtualEndpoint(js, method, path string, proxyOnError, keyless, cacheEnabled, disabled bool) {
	ts.testPrepareVirtualEndpointWithDriver(js, method, path, proxyOnError, keyless, cacheEnabled, disabled, apidef.OttoDriver)
}

func (ts *Test) testPrepareVirtualEndpointWithDriver(js, method, path string, proxyOnError, keyless, cacheEnabled, disabled bool, driver apidef.MiddlewareDriver) {

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "test"
		spec.Proxy.ListenPath = "/"
		spec.UseKeylessAccess = keyless
		spec.Auth = apidef.AuthConfig{AuthHeaderName: "Authorization"}
		spec.CustomMiddleware.Driver = driver
		virtualMeta := apidef.VirtualMeta{
			Disabled:             disabled,
			ResponseFunctionName: "testVirtData",
			FunctionSourceType:   apidef.UseBlob,
			FunctionSourceURI:    base64.StdEncoding.EncodeToString([]byte(js)),
			Path:                 path,
			Method:               method,
			ProxyOnError:         proxyOnError,
		}
		if !keyless {
			virtualMeta.UseSession = true
		}
		v := spec.VersionData.Versions["v1"]
		v.UseExtendedPaths = true
		v.ExtendedPaths = apidef.ExtendedPathsSet{
			Virtual: []apidef.VirtualMeta{virtualMeta},
		}
		spec.VersionData.Versions["v1"] = v

		spec.ConfigData = map[string]interface{}{
			"foo": "x",
			"bar": map[string]interface{}{"y": 3},
		}

		// Address https://github.com/TykTechnologies/tyk/issues/1356
		// VP should work with cache enabled
		spec.CacheOptions = apidef.CacheOptions{
			EnableCache:                cacheEnabled,
			EnableUpstreamCacheControl: true,
			CacheTimeout:               60,
			CacheAllSafeRequests:       true,
		}
	})
}

func TestVirtualEndpoint(t *testing.T) {
	for _, driver := range drivers {
		t.Run(string(driver), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			virtualPath := "/virt1-" + uuid.NewHex()
			ts.testPrepareVirtualEndpointWithDriver(virtTestJS, "GET", virtualPath,
				proxyOnErrorDisabled, keylessAuthEnabled, cacheEnabled, false, driver)

			_, _ = ts.Run(t,
				test.TestCase{
					Path:      virtualPath,
					Code:      202,
					BodyMatch: "foobar",
					HeadersNotMatch: map[string]string{
						cachedResponseHeader: "1",
					},
					HeadersMatch: map[string]string{
						"data-foo":   "x",
						"data-bar-y": "3",
					},
				},
				test.TestCase{
					Path:      virtualPath,
					Code:      202,
					BodyMatch: "foobar",
					HeadersMatch: map[string]string{
						"data-foo":           "x",
						"data-bar-y":         "3",
						cachedResponseHeader: "1",
					},
				},
			)
		})
	}
}

func TestVirtualEndpointNotCached(t *testing.T) {
	for _, driver := range drivers {
		t.Run(string(driver), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			ts.testPrepareVirtualEndpointWithDriver(virtTestJS, "GET", "/virt",
				proxyOnErrorDisabled, keylessAuthEnabled, cacheDisabled, false, driver)

			_, _ = ts.Run(t,
				test.TestCase{
					Path:      "/virt",
					Code:      202,
					BodyMatch: "foobar",
					HeadersNotMatch: map[string]string{
						cachedResponseHeader: "1",
					},
					HeadersMatch: map[string]string{
						"data-foo":   "x",
						"data-bar-y": "3",
					},
				},
				test.TestCase{
					Path:      "/virt",
					Code:      202,
					BodyMatch: "foobar",
					HeadersNotMatch: map[string]string{
						cachedResponseHeader: "1",
					},
					HeadersMatch: map[string]string{
						"data-foo":   "x",
						"data-bar-y": "3",
					},
				},
			)
		})
	}
}

func TestVirtualEndpoint500(t *testing.T) {
	for _, driver := range drivers {
		t.Run(string(driver), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			testErrorResponseWithDriver(ts, t, cacheEnabled, driver)
		})
	}
}

func TestVirtualEndpoint500NotCached(t *testing.T) {
	for _, driver := range drivers {
		t.Run(string(driver), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			testErrorResponseWithDriver(ts, t, cacheDisabled, driver)
		})
	}
}

func testErrorResponseWithDriver(ts *Test, t *testing.T, cache bool, driver apidef.MiddlewareDriver) {
	ts.testPrepareVirtualEndpointWithDriver("abc", "GET", "/abc",
		proxyOnErrorDisabled, keylessAuthEnabled, cache, false, driver)

	_, _ = ts.Run(t,
		test.TestCase{
			Path: "/abc",
			Code: http.StatusInternalServerError,
			HeadersNotMatch: map[string]string{
				cachedResponseHeader: "1",
			},
		},
		test.TestCase{
			Path: "/abc",
			Code: http.StatusInternalServerError,
			HeadersNotMatch: map[string]string{
				cachedResponseHeader: "1",
			},
		},
	)
}

func TestVirtualEndpointSessionMetadata(t *testing.T) {
	for _, driver := range drivers {
		t.Run(string(driver), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			_, key := ts.CreateSession(func(s *user.SessionState) {
				s.AccessRights = map[string]user.AccessDefinition{"test": {
					APIID: "test", Versions: []string{"v1"},
				}}
				s.MetaData = map[string]interface{}{
					"tyk_developer_id":       "5f11cc1ba4b16a176b4a6735",
					"tyk_key_request_fields": map[string]string{"key": "value"},
					"tyk_user_fields":        map[string]string{"key": "value"},
				}
			})

			ts.testPrepareVirtualEndpointWithDriver(virtTestJS, "GET", "/abc",
				proxyOnErrorDisabled, keylessAuthDisabled, cacheEnabled, false, driver)

			_, _ = ts.Run(t,
				test.TestCase{
					Path:    "/abc",
					Headers: map[string]string{"Authorization": key},
					Code:    http.StatusAccepted,
				},
				test.TestCase{
					Path:    "/abc",
					Headers: map[string]string{"Authorization": key},
					Code:    http.StatusAccepted,
				},
			)
		})
	}
}

func BenchmarkVirtualEndpoint(b *testing.B) {
	b.ReportAllocs()

	ts := StartTest(nil)
	defer ts.Close()

	ts.testPrepareVirtualEndpoint(virtTestJS, "GET", "/virt",
		proxyOnErrorEnabled, keylessAuthEnabled, cacheEnabled, false)

	for i := 0; i < b.N; i++ {
		_, _ = ts.Run(b, test.TestCase{
			Path:      "/virt",
			Code:      202,
			BodyMatch: "foobar",
			HeadersMatch: map[string]string{
				"data-foo":   "x",
				"data-bar-y": "3",
			},
		})
	}
}

func TestVirtualEndpointDisabled(t *testing.T) {
	for _, driver := range drivers {
		t.Run(string(driver), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			ts.testPrepareVirtualEndpointWithDriver(virtTestJS, "GET", "/virt2",
				proxyOnErrorDisabled, keylessAuthEnabled, false, true, driver)

			_, _ = ts.Run(t,
				test.TestCase{
					Path:         "/virt2",
					BodyNotMatch: "foobar",
					HeadersNotMatch: map[string]string{
						"data-foo":   "x",
						"data-bar-y": "3",
					},
				},
			)
		})
	}
}

// ---------------------------------------------------------------------------
// preLoadVirtualMetaCodeGoja — unit tests for goja-specific loading branches
// ---------------------------------------------------------------------------

const simpleVirtJS = `
function simpleVirt(request, session, config) {
	var resp = { Body: "ok", Headers: {}, Code: 200 };
	return TykJsResponse(resp, session.meta_data);
}
`

func TestPreLoadVirtualMetaCodeGoja_UseFile(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	// Scripts are confined to middleware_path, so the file lives inside it.
	jsFile := filepath.Join(ts.Gw.GetConfig().MiddlewarePath, "virt-"+uuid.New()+".js")
	require.NoError(t, os.WriteFile(jsFile, []byte(simpleVirtJS), 0644))
	t.Cleanup(func() { assert.NoError(t, os.Remove(jsFile)) })

	meta := &apidef.VirtualMeta{
		FunctionSourceType: apidef.UseFile,
		FunctionSourceURI:  jsFile,
	}

	t.Run("goja", func(t *testing.T) {
		vm := &GojaJSVM{}
		vm.Init(nil, log.NewEntry(), ts.Gw)
		before := len(vm.programs)

		ts.Gw.preLoadVirtualMetaCodeGoja(meta, vm)

		// The JS file should have been compiled and added as a program.
		assert.Greater(t, len(vm.programs), before)
	})

	t.Run("otto", func(t *testing.T) {
		vm := &JSVM{}
		vm.Init(nil, log.NewEntry(), ts.Gw)

		ts.Gw.preLoadVirtualMetaCode(meta, vm)

		fn, err := vm.VM.Get("simpleVirt")
		require.NoError(t, err)
		assert.False(t, fn.IsUndefined(), "script inside middleware_path must be loaded")
	})
}

func TestPreLoadVirtualMetaCodeGoja_UseFile_Missing(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	vm := &GojaJSVM{}
	vm.Init(nil, log.NewEntry(), ts.Gw)
	before := len(vm.programs)

	meta := &apidef.VirtualMeta{
		FunctionSourceType: apidef.UseFile,
		FunctionSourceURI:  filepath.Join(ts.Gw.GetConfig().MiddlewarePath, "nonexistent.js"),
	}

	ts.Gw.preLoadVirtualMetaCodeGoja(meta, vm)
	// File missing → no new program added.
	assert.Equal(t, before, len(vm.programs))
}

func TestPreLoadVirtualMetaCodeGoja_BlobDisabled(t *testing.T) {
	ts := StartTest(func(c *config.Config) {
		c.DisableVirtualPathBlobs = true
	})
	defer ts.Close()

	vm := &GojaJSVM{}
	vm.Init(nil, log.NewEntry(), ts.Gw)
	before := len(vm.programs)

	meta := &apidef.VirtualMeta{
		FunctionSourceType: apidef.UseBlob,
		FunctionSourceURI:  base64.StdEncoding.EncodeToString([]byte(simpleVirtJS)),
	}

	ts.Gw.preLoadVirtualMetaCodeGoja(meta, vm)
	// Blobs disabled → no new program added.
	assert.Equal(t, before, len(vm.programs))
}

func TestPreLoadVirtualMetaCodeGoja_UseBlob_InvalidBase64(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	vm := &GojaJSVM{}
	vm.Init(nil, log.NewEntry(), ts.Gw)
	before := len(vm.programs)

	meta := &apidef.VirtualMeta{
		FunctionSourceType: apidef.UseBlob,
		FunctionSourceURI:  "!!!not-valid-base64!!!",
	}

	ts.Gw.preLoadVirtualMetaCodeGoja(meta, vm)
	// Invalid base64 → no new program added.
	assert.Equal(t, before, len(vm.programs))
}

func TestPreLoadVirtualMetaCodeGoja_UnknownType(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	vm := &GojaJSVM{}
	vm.Init(nil, log.NewEntry(), ts.Gw)
	before := len(vm.programs)

	meta := &apidef.VirtualMeta{
		FunctionSourceType: "unknown-type",
		FunctionSourceURI:  "something",
	}

	ts.Gw.preLoadVirtualMetaCodeGoja(meta, vm)
	// Unknown type → no new program added.
	assert.Equal(t, before, len(vm.programs))
}

func TestPreLoadVirtualMetaCode_RejectsUnsafePath(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.js")
	require.NoError(t, os.WriteFile(secret, []byte(simpleVirtJS), 0o644))

	// Spellings relative to the working directory, which holds middleware_path.
	middlewarePath := ts.Gw.GetConfig().MiddlewarePath
	workingDir, middlewareDir := filepath.Dir(middlewarePath), filepath.Base(middlewarePath)
	sibling := "outside-" + uuid.New()
	link := "escape-" + uuid.New() + ".js"
	require.NoError(t, os.Mkdir(filepath.Join(workingDir, sibling), 0o755))
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(filepath.Join(workingDir, sibling))) })
	require.NoError(t, os.WriteFile(filepath.Join(workingDir, sibling, "secret.js"), []byte(simpleVirtJS), 0o644))
	require.NoError(t, os.Symlink(secret, filepath.Join(middlewarePath, link)))
	t.Cleanup(func() { assert.NoError(t, os.Remove(filepath.Join(middlewarePath, link))) })
	t.Chdir(workingDir)

	locked := "locked-" + uuid.New()
	require.NoError(t, os.Mkdir(filepath.Join(workingDir, locked), 0o000))
	t.Cleanup(func() {
		assert.NoError(t, os.Chmod(filepath.Join(workingDir, locked), 0o755))
		assert.NoError(t, os.Remove(filepath.Join(workingDir, locked)))
	})

	paths := []string{
		secret + "/x.js",
		secret,
		middlewareDir + "/" + link,
		sibling + "/secret.js",
		middlewareDir + "/../" + sibling + "/secret.js",
	}
	if os.Geteuid() != 0 {
		paths = append(paths, "../"+locked+"/x.js")
	}

	// The rejection log must name the API but never the host path.
	assertSanitizedRejection := func(t *testing.T, hook *logrustest.Hook) {
		t.Helper()

		var rejected bool
		for _, e := range hook.AllEntries() {
			msg, err := e.String()
			require.NoError(t, err)
			assert.NotContains(t, msg, outside, "log entry leaks the host path")
			assert.NotContains(t, msg, "secret.js", "log entry leaks the host path")
			assert.NotContains(t, msg, sibling, "log entry leaks the host path")
			assert.NotContains(t, msg, link, "log entry leaks the host path")
			assert.NotContains(t, msg, locked, "log entry leaks the host path")
			if e.Level == logrus.WarnLevel && strings.Contains(e.Message, "Virtual endpoint script path rejected") {
				rejected = true
				assert.Equal(t, "test-api", e.Data["api_id"])
			}
		}
		assert.True(t, rejected, "expected a rejection warning")
	}

	metaFor := func(path string) *apidef.VirtualMeta {
		return &apidef.VirtualMeta{
			ResponseFunctionName: "simpleVirt",
			FunctionSourceType:   apidef.UseFile,
			FunctionSourceURI:    path,
		}
	}

	for _, path := range paths {
		t.Run("goja "+path, func(t *testing.T) {
			logger, hook := logrustest.NewNullLogger()
			logger.SetLevel(logrus.DebugLevel)
			vm := &GojaJSVM{}
			vm.Init(nil, logger.WithField("api_id", "test-api"), ts.Gw)
			before := len(vm.programs)

			ts.Gw.preLoadVirtualMetaCodeGoja(metaFor(path), vm)

			assert.Equal(t, before, len(vm.programs))
			assertSanitizedRejection(t, hook)
		})

		t.Run("otto "+path, func(t *testing.T) {
			logger, hook := logrustest.NewNullLogger()
			logger.SetLevel(logrus.DebugLevel)
			vm := &JSVM{}
			vm.Init(nil, logger.WithField("api_id", "test-api"), ts.Gw)

			ts.Gw.preLoadVirtualMetaCode(metaFor(path), vm)

			fn, err := vm.VM.Get("simpleVirt")
			require.NoError(t, err)
			assert.True(t, fn.IsUndefined(), "script outside middleware_path must not be loaded")
			assertSanitizedRejection(t, hook)
		})
	}

	t.Run("flag on loads the script", func(t *testing.T) {
		origLoader := ts.Gw.JSAssetLoader
		defer func() { ts.Gw.JSAssetLoader = origLoader }()
		var err error
		ts.Gw.JSAssetLoader, err = assetloader.New(ts.Gw.GetConfig().MiddlewarePath, assetloader.WithAllowUnsafe(true))
		require.NoError(t, err)

		vm := &GojaJSVM{}
		vm.Init(nil, log.NewEntry(), ts.Gw)
		before := len(vm.programs)

		ts.Gw.preLoadVirtualMetaCodeGoja(metaFor(secret), vm)

		assert.Greater(t, len(vm.programs), before)
	})
}

func TestVirtualEndpoint_FilePathConfinement(t *testing.T) {
	const script = `
function confinedVirt(request, session, config) {
	return TykJsResponse({Body: "%s", Headers: {}, Code: 200}, session.meta_data);
}
`

	type apiBuilder func(path string) *APISpec

	classic := func(driver apidef.MiddlewareDriver) apiBuilder {
		return func(path string) *APISpec {
			return BuildAPI(func(spec *APISpec) {
				spec.Proxy.ListenPath = "/"
				spec.UseKeylessAccess = true
				spec.CustomMiddleware.Driver = driver
				UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
					v.UseExtendedPaths = true
					v.ExtendedPaths.Virtual = []apidef.VirtualMeta{{
						ResponseFunctionName: "confinedVirt",
						FunctionSourceType:   apidef.UseFile,
						FunctionSourceURI:    path,
						Path:                 "/virt",
						Method:               http.MethodGet,
					}}
				})
			})[0]
		}
	}

	oasAPI := func(path string) *APISpec {
		return BuildOASAPI(func(oasDef *oas.OAS) {
			tykExt := oasDef.GetTykExtension()
			tykExt.Info.State.Active = true
			tykExt.Server.ListenPath = oas.ListenPath{Value: "/", Strip: false}
			tykExt.Middleware = &oas.Middleware{Operations: oas.Operations{
				"virtget": &oas.Operation{
					VirtualEndpoint: &oas.VirtualEndpoint{Enabled: true, FunctionName: "confinedVirt", Path: path},
				},
			}}

			oasDef.Paths = openapi3.NewPaths()
			oasDef.Paths.Set("/virt", &openapi3.PathItem{
				Get: &openapi3.Operation{OperationID: "virtget", Responses: openapi3.NewResponses()},
			})
		})[0]
	}

	builders := map[string]apiBuilder{
		"classic otto": classic(apidef.OttoDriver),
		"classic goja": classic(apidef.JavaScriptDriver),
		"oas":          oasAPI,
	}

	// setup writes a script inside middleware_path, one outside it and a symlink between them.
	setup := func(t *testing.T, ts *Test) (inside, secret, link string) {
		t.Helper()

		middlewarePath := ts.Gw.GetConfig().MiddlewarePath
		id := uuid.New()
		inside, link = "virt-"+id+".js", "escape-"+id+".js"
		secret = filepath.Join(t.TempDir(), "secret.js")

		require.NoError(t, os.WriteFile(filepath.Join(middlewarePath, inside), []byte(fmt.Sprintf(script, "inside-script")), 0o644))
		require.NoError(t, os.WriteFile(secret, []byte(fmt.Sprintf(script, "outside-script")), 0o644))
		require.NoError(t, os.Symlink(secret, filepath.Join(middlewarePath, link)))
		t.Cleanup(func() {
			assert.NoError(t, os.Remove(filepath.Join(middlewarePath, inside)))
			assert.NoError(t, os.Remove(filepath.Join(middlewarePath, link)))
		})

		return inside, secret, link
	}

	for name, build := range builders {
		t.Run(name, func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			inside, secret, link := setup(t, ts)

			realMiddlewarePath, err := filepath.EvalSymlinks(ts.Gw.GetConfig().MiddlewarePath)
			require.NoError(t, err)
			realSecret, err := filepath.EvalSymlinks(secret)
			require.NoError(t, err)
			traversal, err := filepath.Rel(realMiddlewarePath, realSecret)
			require.NoError(t, err)

			for caseName, path := range map[string]string{"absolute": secret, "traversal": traversal, "symlink": link} {
				t.Run("rejects "+caseName, func(t *testing.T) {
					hook := log.GetTestHook(t)
					ts.Gw.LoadAPI(build(path))

					_, _ = ts.Run(t, test.TestCase{Path: "/virt", Code: http.StatusInternalServerError,
						BodyNotMatch: "outside-script"})

					var rejected, failed bool
					for _, e := range hook.AllEntries() {
						msg := e.Message
						for _, field := range e.Data {
							msg += " " + fmt.Sprint(field)
						}
						assert.NotContains(t, msg, filepath.Dir(secret), "log entry leaks the script path")
						assert.NotContains(t, msg, "secret.js", "log entry leaks the script path")
						assert.NotContains(t, msg, link, "log entry leaks the script path")
						rejected = rejected || strings.Contains(e.Message, "Virtual endpoint script path rejected")
						failed = failed || strings.Contains(e.Message, "Error during virtual endpoint execution")
					}
					assert.True(t, rejected, "expected a rejection warning")
					assert.True(t, failed, "expected the request error to be logged")
				})
			}

			t.Run("runs a script inside the root", func(t *testing.T) {
				ts.Gw.LoadAPI(build(inside))

				_, _ = ts.Run(t, test.TestCase{Path: "/virt", Code: http.StatusOK, BodyMatch: "inside-script"})
			})

			t.Run("runs a script spelled from the working directory", func(t *testing.T) {
				middlewarePath := ts.Gw.GetConfig().MiddlewarePath
				t.Chdir(filepath.Dir(middlewarePath))
				ts.Gw.LoadAPI(build(filepath.Base(middlewarePath) + "/" + inside))

				_, _ = ts.Run(t, test.TestCase{Path: "/virt", Code: http.StatusOK, BodyMatch: "inside-script"})
			})
		})

		t.Run(name+" flag allows unsafe paths", func(t *testing.T) {
			ts := StartTest(func(c *config.Config) {
				c.AllowUnsafeVirtualEndpointPaths = true
			})
			defer ts.Close()

			_, secret, _ := setup(t, ts)
			ts.Gw.LoadAPI(build(secret))

			_, _ = ts.Run(t, test.TestCase{Path: "/virt", Code: http.StatusOK, BodyMatch: "outside-script"})
		})
	}
}

// Accepted paths keep the log output they had before scripts were confined.
func TestPreLoadVirtualMetaCode_ScriptLogs(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	workingDir := t.TempDir()
	middleware := filepath.Join(workingDir, "middleware")
	require.NoError(t, os.MkdirAll(filepath.Join(middleware, "dir"), 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(middleware, "private"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(middleware, "virt.js"), []byte(simpleVirtJS), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(middleware, "file"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(middleware, "private", "x.js"), []byte(simpleVirtJS), 0o644))
	require.NoError(t, os.Chmod(filepath.Join(middleware, "private"), 0o000))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(filepath.Join(middleware, "private"), 0o755)) })
	t.Chdir(workingDir)

	origLoader := ts.Gw.JSAssetLoader
	defer func() { ts.Gw.JSAssetLoader = origLoader }()

	load := map[string]func(*apidef.VirtualMeta, *logrus.Entry){
		"otto": func(meta *apidef.VirtualMeta, logger *logrus.Entry) {
			vm := &JSVM{}
			vm.Init(nil, logger, ts.Gw)
			ts.Gw.preLoadVirtualMetaCode(meta, vm)
		},
		"goja": func(meta *apidef.VirtualMeta, logger *logrus.Entry) {
			vm := &GojaJSVM{}
			vm.Init(nil, logger, ts.Gw)
			ts.Gw.preLoadVirtualMetaCodeGoja(meta, vm)
		},
	}

	failures := map[string]string{
		"middleware/missing.js": "open middleware/missing.js: no such file or directory",
		"middleware/dir":        "read middleware/dir: is a directory",
		"middleware/file/x.js":  "open middleware/file/x.js: not a directory",
	}
	if os.Geteuid() != 0 {
		failures["middleware/private/x.js"] = "open middleware/private/x.js: permission denied"
	}

	for _, allowUnsafe := range []bool{false, true} {
		loader, err := assetloader.New("middleware",
			assetloader.WithAllowUnsafe(allowUnsafe),
			assetloader.WithRootOptions(osutil.WithWorkingDirFirst()))
		require.NoError(t, err)
		ts.Gw.JSAssetLoader = loader

		for driver, run := range load {
			// otto opens a folder before failing to read it, goja fails in the read.
			folderMessage := "Failed to open Endpoint JS"
			if driver == "otto" {
				folderMessage = "Could not load virtual endpoint JS"
			}

			entries := func(path string) []*logrus.Entry {
				logger, hook := logrustest.NewNullLogger()
				logger.SetLevel(logrus.DebugLevel)
				run(&apidef.VirtualMeta{FunctionSourceType: apidef.UseFile, FunctionSourceURI: path}, logrus.NewEntry(logger))
				return hook.AllEntries()
			}

			assertLoading := func(t *testing.T, all []*logrus.Entry, path string) {
				t.Helper()
				var found bool
				for _, e := range all {
					found = found || (e.Level == logrus.DebugLevel && e.Message == "Loading JS Endpoint File: "+path)
				}
				assert.True(t, found, "expected the loading debug entry")
			}

			t.Run(fmt.Sprintf("%s unsafe=%v accepted", driver, allowUnsafe), func(t *testing.T) {
				assertLoading(t, entries("middleware/virt.js"), "middleware/virt.js")
			})

			for path, want := range failures {
				t.Run(fmt.Sprintf("%s unsafe=%v %s", driver, allowUnsafe, path), func(t *testing.T) {
					all := entries(path)
					assertLoading(t, all, path)

					message := "Failed to open Endpoint JS"
					if path == "middleware/dir" {
						message = folderMessage
					}

					var got string
					for _, e := range all {
						if e.Message == message {
							failure, ok := e.Data[logrus.ErrorKey].(error)
							require.True(t, ok)
							got = failure.Error()
						}
					}
					assert.Equal(t, want, got)
				})
			}
		}
	}
}

// Inline code is logged as before; only file scripts have their path redacted.
func TestVirtualEndpoint_RequestErrorLog(t *testing.T) {
	for _, driver := range drivers {
		t.Run(string(driver), func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			ts.testPrepareVirtualEndpointWithDriver("abc", "GET", "/abc",
				proxyOnErrorDisabled, keylessAuthEnabled, cacheDisabled, false, driver)

			hook := log.GetTestHook(t)
			_, _ = ts.Run(t, test.TestCase{Path: "/abc", Code: http.StatusInternalServerError})

			var logged []*apidef.VirtualMeta
			for _, e := range hook.AllEntries() {
				if strings.Contains(e.Message, "Error during virtual endpoint execution") {
					meta, ok := e.Data["vmeta"].(*apidef.VirtualMeta)
					require.True(t, ok)
					logged = append(logged, meta)
				}
			}

			require.Len(t, logged, 1)
			assert.Equal(t, apidef.UseBlob, logged[0].FunctionSourceType)
			assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("abc")), logged[0].FunctionSourceURI)
		})
	}
}

// The API load log must not name the host path of a script root that cannot be opened.
func TestPreLoadVirtualMetaCode_UnavailableScriptRootLog(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	missing := filepath.Join(t.TempDir(), "missing-root")
	origLoader := ts.Gw.JSAssetLoader
	defer func() { ts.Gw.JSAssetLoader = origLoader }()
	ts.Gw.JSAssetLoader = NewGateway(config.Config{MiddlewarePath: missing}, context.Background()).JSAssetLoader

	load := map[string]func(*apidef.VirtualMeta, *logrus.Entry){
		"otto": func(meta *apidef.VirtualMeta, logger *logrus.Entry) {
			vm := &JSVM{}
			vm.Init(nil, logger, ts.Gw)
			ts.Gw.preLoadVirtualMetaCode(meta, vm)
		},
		"goja": func(meta *apidef.VirtualMeta, logger *logrus.Entry) {
			vm := &GojaJSVM{}
			vm.Init(nil, logger, ts.Gw)
			ts.Gw.preLoadVirtualMetaCodeGoja(meta, vm)
		},
	}

	for driver, run := range load {
		t.Run(driver, func(t *testing.T) {
			logger, hook := logrustest.NewNullLogger()
			logger.SetLevel(logrus.DebugLevel)

			run(&apidef.VirtualMeta{FunctionSourceType: apidef.UseFile, FunctionSourceURI: "virt.js"}, logrus.NewEntry(logger))

			var reported bool
			for _, e := range hook.AllEntries() {
				msg := e.Message
				for _, field := range e.Data {
					msg += " " + fmt.Sprint(field)
				}
				assert.NotContains(t, msg, "missing-root", "log entry leaks the script root")
				reported = reported || strings.Contains(msg, "script root is not available")
			}
			assert.True(t, reported, "expected the unavailable root to be logged")
		})
	}
}

// Only rejected paths are redacted; a script that was allowed to load keeps its path in the request error log.
func TestVirtualEndpoint_RequestErrorLogKeepsAllowedPath(t *testing.T) {
	const throwing = `function testVirtData(request, session, config) { throw new Error("boom") }`

	for _, driver := range drivers {
		for name, allowUnsafe := range map[string]bool{"inside the root": false, "outside with the flag": true} {
			t.Run(fmt.Sprintf("%s %s", driver, name), func(t *testing.T) {
				ts := StartTest(func(c *config.Config) {
					c.AllowUnsafeVirtualEndpointPaths = allowUnsafe
				})
				defer ts.Close()

				dir := ts.Gw.GetConfig().MiddlewarePath
				if allowUnsafe {
					dir = t.TempDir()
				}
				file, err := os.CreateTemp(dir, "throwing-*.js")
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, os.Remove(file.Name())) })
				_, err = file.WriteString(throwing)
				require.NoError(t, err)
				require.NoError(t, file.Close())

				uri := file.Name()
				if !allowUnsafe {
					uri = filepath.Base(uri)
				}

				ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
					spec.Proxy.ListenPath = "/"
					spec.CustomMiddleware.Driver = driver
					UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
						v.ExtendedPaths.Virtual = []apidef.VirtualMeta{{
							ResponseFunctionName: "testVirtData",
							FunctionSourceType:   apidef.UseFile,
							FunctionSourceURI:    uri,
							Path:                 "/virt",
							Method:               http.MethodGet,
						}}
					})
				})

				hook := log.GetTestHook(t)
				_, _ = ts.Run(t, test.TestCase{Path: "/virt", Code: http.StatusInternalServerError})

				var logged []string
				for _, e := range hook.AllEntries() {
					if strings.Contains(e.Message, "Error during virtual endpoint execution") {
						meta, ok := e.Data["vmeta"].(*apidef.VirtualMeta)
						require.True(t, ok)
						logged = append(logged, meta.FunctionSourceURI)
					}
				}
				assert.Equal(t, []string{uri}, logged)
			})
		}
	}
}
