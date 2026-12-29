package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

var testRewriterData = []struct {
	name        string
	pattern, to string
	in, want    string
}{
	{
		"Encoded",
		"/test/payment-intents", "/change/to/me",
		"/test/payment%2Dintents", "/change/to/me",
	},
	{
		"MatchEncodedChars",
		"^(.+)%2[Dd](.+)$", "/change/to/me",
		"/test/payment%2Dintents", "/change/to/me",
	},
	{
		"Straight",
		"/test/straight/rewrite", "/change/to/me",
		"/test/straight/rewrite", "/change/to/me",
	},
	{
		"OneVal",
		"test/val/(.*)", "change/to/$1",
		"/test/val/VALUE", "change/to/VALUE",
	},
	{
		"OneVal Special Case",
		"test/val/(.*)", "/test/val/$1",
		"/test/val/VALUE%2C", "/test/val/VALUE%2C",
	},
	{
		"OneVal Special Case With Query Param Encoded",
		"test/val/(.*)", "/test/val/$1",
		"/test/val/VALUE%2C?a=te%2Cst", "/test/val/VALUE%2C?a=te%2Cst",
	},
	{
		"ThreeVals",
		"/test/val/(.*)/space/(.*)/and/then/(.*)", "/change/to/$1/$2/$3",
		"/test/val/ONE/space/TWO/and/then/THREE", "/change/to/ONE/TWO/THREE",
	},
	{
		"Reverse",
		"/test/val/(.*)/space/(.*)/and/then/(.*)", "/change/to/$3/$2/$1",
		"/test/val/ONE/space/TWO/and/then/THREE", "/change/to/THREE/TWO/ONE",
	},
	{
		"Missing",
		"/test/val/(.*)/space/(.*)/and/then/(.*)", "/change/to/$1/$2",
		"/test/val/ONE/space/TWO/and/then/THREE", "/change/to/ONE/TWO",
	},
	{
		"MissingAgain",
		"/test/val/(.*)/space/(.*)/and/then/(.*)", "/change/to/$3/$1",
		"/test/val/ONE/space/TWO/and/then/THREE", "/change/to/THREE/ONE",
	},
	{
		"QS",
		"(.*)", "$1&newParam=that",
		"/foo/bar?param1=this", "/foo/bar?param1=this&newParam=that",
	},
	{
		"QS2",
		"/test/val/(.*)/space/(.*)/and/then(.*)", "/change/to/$2/$1$3",
		"/test/val/ONE/space/TWO/and/then?param1=this", "/change/to/TWO/ONE?param1=this",
	},
}

type testRewriterCase struct {
	name     string
	meta     *apidef.URLRewriteMeta
	reqMaker func() *http.Request
	want     string
}

func prepareRewriterCases() []testRewriterCase {
	tcs := make([]testRewriterCase, len(testRewriterData))
	for i, td := range testRewriterData {
		reqTarget := td.in
		tcs[i] = testRewriterCase{
			name: td.name,
			meta: &apidef.URLRewriteMeta{
				MatchPattern: td.pattern,
				RewriteTo:    td.to,
			},
			reqMaker: func() *http.Request {
				return httptest.NewRequest("GET", reqTarget, nil)
			},
			want: td.want,
		}
	}
	return tcs
}

func TestRewriter(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	cases := prepareRewriterCases()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.reqMaker()
			got, err := ts.Gw.urlRewrite(tc.meta, r)
			if err != nil {
				t.Error("compile failed:", err)
			}
			if got != tc.want {
				t.Errorf("rewrite failed, want %q, got %q", tc.want, got)
			}
		})
	}
}
func BenchmarkRewriter(b *testing.B) {
	ts := StartTest(nil)
	defer ts.Close()

	cases := prepareRewriterCases()
	//warm-up regexp caches
	for _, tc := range cases {
		r := tc.reqMaker()
		_, err := ts.Gw.urlRewrite(tc.meta, r)
		if err != nil {
			b.Errorf("benchmark failed %s", err.Error())
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for _, tc := range cases {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			r := tc.reqMaker()
			b.StartTimer()
			_, err := ts.Gw.urlRewrite(tc.meta, r)
			if err != nil {
				b.Errorf("benchmark failed %s", err.Error())
			}
		}
	}
}

func TestRewriterTriggers(t *testing.T) {
	type TestDef struct {
		name           string
		pattern, to    string
		in, want       string
		triggerConf    []apidef.RoutingTrigger
		req            *http.Request
		payloadTrigger bool
	}

	ts := StartTest(nil)
	defer ts.Close()

	tests := []func() TestDef{
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			patt := "hello"
			r.Header.Set("x-test", patt)

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()

			return TestDef{
				"Header Single",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/hello",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			r.Header.Set("x-test", "hello-world")

			hOpt := apidef.StringRegexMap{MatchPattern: "hello-(\\w+)"}
			hOpt.Init()

			return TestDef{
				"Header Single Group",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/world",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-0-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			patt := "bar"
			r.Header.Set("x-test-Two", patt)

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			return TestDef{
				"Header Multi Any",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test":     hOpt,
								"x-test-Two": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-Two-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			patt := "bar"
			r.Header.Set("x-test-Two", patt)

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			return TestDef{
				"Header Multi All Fail",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/ignore",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test":     hOpt,
								"x-test-Two": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-Two-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			// Same header sent twice (both matching); the second "all" condition
			// x-test-Two is absent. The trigger must NOT fire: a single option
			// matching multiple values must not satisfy an "all" group on its own.
			r.Header.Add("x-test", "hello")
			r.Header.Add("x-test", "hello")

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			return TestDef{
				"Header Multi All Duplicate Value Does Not Over-Count",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/ignore",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test":     hOpt,
								"x-test-Two": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			r.Header.Set("x-test-Two", "bar")
			r.Header.Set("x-test", "hello")

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			return TestDef{
				"Header Multi All Pass",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/hello",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test":     hOpt,
								"x-test-Two": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			r.Header.Set("y-test", "baz")
			r.Header.Set("y-test-Two", "qux")

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			hOpt3 := apidef.StringRegexMap{MatchPattern: "baz"}
			hOpt3.Init()
			hOpt4 := apidef.StringRegexMap{MatchPattern: "fnee"}
			hOpt4.Init()

			return TestDef{
				"Header Many Multi Any Pass",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/baz",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test":     hOpt,
								"x-test-Two": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-0",
					},
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"y-test":     hOpt3,
								"y-test-Two": hOpt4,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-1-Y-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			r.Header.Set("x-test", "hello")
			r.Header.Set("x-test-Two", "world")

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "w.*", Reverse: true}
			hOpt2.Init()

			return TestDef{
				"Header Reverse Logic Any Pass",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/hello",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test":     hOpt,
								"x-test-Two": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/straight/rewrite", nil)

			r.Header.Set("x-test", "hello")
			r.Header.Set("x-test-Two", "world")

			hOpt := apidef.StringRegexMap{MatchPattern: "hello"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "w.*", Reverse: true}
			hOpt2.Init()

			return TestDef{
				"Header Reverse Logic All Fail",
				"/test/straight/rewrite", "/change/to/me/ignore",
				"/test/straight/rewrite", "/change/to/me/ignore",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test":     hOpt,
								"x-test-Two": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo", nil)

			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()

			return TestDef{
				"Query Single",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/foo",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-x_test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo-bar", nil)

			hOpt := apidef.StringRegexMap{MatchPattern: "foo-(\\w+)"}
			hOpt.Init()

			return TestDef{
				"Query Single Group",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-x_test-0-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo&y_test=bar", nil)

			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			return TestDef{
				"Query Multi All",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
								"y_test": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-y_test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo", nil)
			r.Header.Set("y-test", "qux")

			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			return TestDef{
				"Multi Multi Type Any",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/foo",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
							},
							HeaderMatches: map[string]apidef.StringRegexMap{
								"y-test": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-x_test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo", nil)
			r.Header.Set("y-test", "bar")

			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()

			return TestDef{
				"Multi Multi Type All",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
							},
							HeaderMatches: map[string]apidef.StringRegexMap{
								"y-test": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-Y-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo", nil)
			r.Header.Set("y-test", "bar")
			r.Header.Set("z-test", "fnee")

			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()
			hOpt3 := apidef.StringRegexMap{MatchPattern: "baz"}
			hOpt3.Init()

			return TestDef{
				"Multi Multi Type All Fail",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/ignore",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
							},
							HeaderMatches: map[string]apidef.StringRegexMap{
								"y-test": hOpt2,
								"z-test": hOpt3,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-Y-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo", nil)
			r.Header.Set("y-test", "bar")
			r.Header.Set("z-test", "baz")

			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()
			hOpt3 := apidef.StringRegexMap{MatchPattern: "baz", Reverse: true}
			hOpt3.Init()

			return TestDef{
				"Multi Multi Type Reverse Logic All Fail",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/ignore",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
							},
							HeaderMatches: map[string]apidef.StringRegexMap{
								"y-test": hOpt2,
								"z-test": hOpt3,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-Y-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/query/rewrite?x_test=foo", nil)
			r.Header.Set("y-test", "bar")
			r.Header.Set("z-test", "baz")

			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt2.Init()
			hOpt3 := apidef.StringRegexMap{MatchPattern: "baz", Reverse: true}
			hOpt3.Init()

			return TestDef{
				"Multi Multi Type Reverse Logic All Fail",
				"/test/query/rewrite", "/change/to/me/ignore",
				"/test/query/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							QueryValMatches: map[string]apidef.StringRegexMap{
								"x_test": hOpt,
							},
							HeaderMatches: map[string]apidef.StringRegexMap{
								"y-test": hOpt2,
								"z-test": hOpt3,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-Y-Test-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"bar"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))

			hOpt := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt.Init()

			return TestDef{
				"Payload Single",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"barxxx", "fooble":"baryyy"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))

			hOpt := apidef.StringRegexMap{MatchPattern: "bar\\w*"}
			hOpt.Init()

			return TestDef{
				"Payload Multiple Match",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me/barxxx/baryyy",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload-0/$tyk_context.trigger-0-payload-1",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"barxxx", "fooble":"baryyy"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))

			hOpt := apidef.StringRegexMap{MatchPattern: "bar(\\w*)"}
			hOpt.Init()

			return TestDef{
				"Payload Multiple Match Groups",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me/xxx/yyy",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload-0-0/$tyk_context.trigger-0-payload-1-0",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"barxxx", "fooble":"baryyy"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))

			hOpt := apidef.StringRegexMap{MatchPattern: "bar(\\w*)"}
			hOpt.Init()

			return TestDef{
				"Payload Multiple Match Groups",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me/xxx/yyy",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload-0-0/$tyk_context.trigger-0-payload-1-0",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"bar"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))
			r.Header.Set("x-test", "apple")

			hOpt := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "apple"}
			hOpt2.Init()

			return TestDef{
				"Multi Type All",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me/bar/apple",
				[]apidef.RoutingTrigger{
					{
						On: apidef.All,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload-0/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"bar"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))
			r.Header.Set("x-test", "apple")

			hOpt := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "apple", Reverse: true}
			hOpt2.Init()

			return TestDef{
				"Multi Multi Type Reverse Logic Any 1",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me/bar/",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload-0/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()

			return TestDef{
				"PathPart Single",
				"/test/foo/rewrite", "/change/to/me/ignore",
				"/test/foo/rewrite", "/change/to/me/foo",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PathPartMatches: map[string]apidef.StringRegexMap{
								"pathpart": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-pathpart-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"bar"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))
			r.Header.Set("x-test", "apple")

			hOpt := apidef.StringRegexMap{MatchPattern: "bar", Reverse: true}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "apple"}
			hOpt2.Init()

			return TestDef{
				"Multi Multi Type Reverse Logic Any 2",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me//apple",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload-0/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			var jsonStr = []byte(`{"foo":"bar"}`)
			r, _ := http.NewRequest("POST", "/test/pl/rewrite", bytes.NewBuffer(jsonStr))
			r.Header.Set("x-test", "apple")

			hOpt := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt.Init()
			hOpt2 := apidef.StringRegexMap{MatchPattern: "apple", Reverse: true}
			hOpt2.Init()

			return TestDef{
				"Multi Multi Type Reverse Logic Any 3",
				"/test/pl/rewrite", "/change/to/me/ignore",
				"/test/pl/rewrite", "/change/to/me/bar/",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PayloadMatches: hOpt,
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test": hOpt2,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-payload-0/$tyk_context.trigger-0-X-Test-0",
					},
				},
				r,
				true,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foobar/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "foo(\\w+)"}
			hOpt.Init()

			return TestDef{
				"PathPart Single Group",
				"/test/foobar/rewrite", "/change/to/me/ignore",
				"/test/foobar/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PathPartMatches: map[string]apidef.StringRegexMap{
								"pathpart": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-pathpart-0-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite/foo", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()

			return TestDef{
				"PathPart MoreParts",
				"/test/foo/rewrite/foo", "/change/to/me/ignore",
				"/test/foo/rewrite/foo", "/change/to/me/foo/biz/foo",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PathPartMatches: map[string]apidef.StringRegexMap{
								"pathpart": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-pathpart-0/biz/$tyk_context.trigger-0-pathpart-1",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt.Init()

			ctxSetSession(r, &user.SessionState{
				MetaData: map[string]interface{}{
					"rewrite": "bar-baz",
				},
			}, false, ts.Gw.GetConfig().HashKeys)

			return TestDef{
				"Meta Simple",
				"/test/foo/rewrite", "/change/to/me/ignore",
				"/test/foo/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							SessionMetaMatches: map[string]apidef.StringRegexMap{
								"rewrite": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-rewrite",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "bar-(\\w+)"}
			hOpt.Init()

			ctxSetSession(r, &user.SessionState{
				MetaData: map[string]interface{}{
					"rewrite": "bar-baz",
				},
			}, false, ts.Gw.GetConfig().HashKeys)

			return TestDef{
				"Meta Simple Group",
				"/test/foo/rewrite", "/change/to/me/ignore",
				"/test/foo/rewrite", "/change/to/me/baz",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							SessionMetaMatches: map[string]apidef.StringRegexMap{
								"rewrite": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-rewrite-0",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt.Init()

			ctxSetSession(r, &user.SessionState{
				MetaData: map[string]interface{}{
					"rewrite": "bar-baz",
					"somevar": "someval",
				},
			}, false, ts.Gw.GetConfig().HashKeys)

			return TestDef{
				"Meta Value from Session",
				"/test/foo/rewrite", "/change/to/me/ignore",
				"/test/foo/rewrite", "/change/to/me/bar/someval",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							SessionMetaMatches: map[string]apidef.StringRegexMap{
								"rewrite": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-rewrite/$tyk_meta.somevar",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "bar"}
			hOpt.Init()

			ctxSetData(r, map[string]interface{}{
				"rewrite": "bar-baz",
			})

			return TestDef{
				"Request context",
				"/test/foo/rewrite", "/change/to/me/ignore",
				"/test/foo/rewrite", "/change/to/me/bar",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							RequestContextMatches: map[string]apidef.StringRegexMap{
								"rewrite": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-rewrite",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()

			ctxSetSession(r, &user.SessionState{
				MetaData: map[string]interface{}{
					"rewrite": "bar-baz",
				},
			}, false, ts.Gw.GetConfig().HashKeys)

			return TestDef{
				"Variable not found",
				"/test/foo/rewrite", "/change/to/me/ignore",
				"/test/foo/rewrite", "/change/to/me/foo//",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PathPartMatches: map[string]apidef.StringRegexMap{
								"pathpart": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-pathpart-0/$tyk_context.nonexistent/$tyk_meta.nonexistent",
					},
				},
				r,
				false,
			}
		},
		func() TestDef {
			r, _ := http.NewRequest("GET", "/test/foo/rewrite", nil)
			hOpt := apidef.StringRegexMap{MatchPattern: "foo"}
			hOpt.Init()

			return TestDef{
				"Session not found",
				"/test/foo/rewrite", "/change/to/me/ignore",
				"/test/foo/rewrite", "/change/to/me/foo/",
				[]apidef.RoutingTrigger{
					{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							PathPartMatches: map[string]apidef.StringRegexMap{
								"pathpart": hOpt,
							},
						},
						RewriteTo: "/change/to/me/$tyk_context.trigger-0-pathpart-0/$tyk_meta.nonexistent",
					},
				},
				r,
				false,
			}
		},
	}
	for _, tf := range tests {
		tc := tf()
		t.Run(tc.name, func(t *testing.T) {

			testConf := apidef.URLRewriteMeta{
				MatchPattern: tc.pattern,
				RewriteTo:    tc.to,
				Triggers:     tc.triggerConf,
			}

			got, err := ts.Gw.urlRewrite(&testConf, tc.req)
			if err != nil {
				t.Error("compile failed:", err)
			}

			//added check to ensure that reading the payload to check for the trigger does not break the request
			if tc.payloadTrigger {
				body, err := io.ReadAll(tc.req.Body)
				assert.NotEqual(t, "", string(body))
				assert.NoError(t, err)
			}

			if got != tc.want {
				t.Errorf("rewrite failed, want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestInitTriggerRx(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	// prepare test data
	testRewriteMW := &URLRewriteMiddleware{
		BaseMiddleware: &BaseMiddleware{
			Spec: &APISpec{
				APIDefinition: &apidef.APIDefinition{},
			},
			Gw: ts.Gw,
		},
	}
	testRewriteMW.Spec.APIDefinition.VersionData = struct {
		NotVersioned   bool                          `bson:"not_versioned" json:"not_versioned"`
		DefaultVersion string                        `bson:"default_version" json:"default_version"`
		Versions       map[string]apidef.VersionInfo `bson:"versions" json:"versions"`
	}{}

	routingTriggerOptions := apidef.RoutingTriggerOptions{
		HeaderMatches: map[string]apidef.StringRegexMap{
			"abc": {
				MatchPattern: "^abc.*",
			},
		},
		QueryValMatches: map[string]apidef.StringRegexMap{
			"def": {
				MatchPattern: "^def.*",
			},
		},
		PayloadMatches: apidef.StringRegexMap{
			MatchPattern: "^ghi.*",
		},
	}

	extendedPathsSet := apidef.ExtendedPathsSet{
		URLRewrite: []apidef.URLRewriteMeta{
			{
				Triggers: []apidef.RoutingTrigger{
					{
						Options: routingTriggerOptions,
					},
				},
			},
		},
	}
	testRewriteMW.Spec.APIDefinition.VersionData.Versions = map[string]apidef.VersionInfo{
		"Default": {
			ExtendedPaths: extendedPathsSet,
		},
	}

	// run method under test
	testRewriteMW.InitTriggerRx()

	// assert HeaderMatches
	headerMatch := testRewriteMW.
		Spec.
		APIDefinition.
		VersionData.
		Versions["Default"].
		ExtendedPaths.
		URLRewrite[0].
		Triggers[0].
		Options.
		HeaderMatches["abc"]
	if headerMatch.Check("abc") == "" {
		t.Errorf("Expected HeaderMatches initialized and matched, received no match")
	}

	// assert QueryValMatches
	queryValMatch := testRewriteMW.
		Spec.
		APIDefinition.
		VersionData.
		Versions["Default"].
		ExtendedPaths.
		URLRewrite[0].
		Triggers[0].
		Options.
		QueryValMatches["def"]
	if queryValMatch.Check("def") == "" {
		t.Errorf("Expected QueryValMatches initialized and matched, received no match")
	}

	// assert PayloadMatches
	payloadMatch := testRewriteMW.
		Spec.
		APIDefinition.
		VersionData.
		Versions["Default"].
		ExtendedPaths.
		URLRewrite[0].
		Triggers[0].
		Options.
		PayloadMatches
	if payloadMatch.Check("ghi") == "" {
		t.Errorf("Expected PayloadMatches initialized and matched, received no match")
	}
}

func TestURLRewriteCaseSensitivity(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	assert := func(relativePath string, requestedPath string, bodyMatch string) {
		ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.Proxy.ListenPath = "/"
			UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
				v.ExtendedPaths.URLRewrite = []apidef.URLRewriteMeta{{
					Path:         relativePath,
					Method:       "GET",
					MatchPattern: requestedPath,
					RewriteTo:    "/xyz",
				}}
			})
		})

		ts.Run(t, test.TestCase{
			Path: requestedPath, Code: 200, BodyMatch: bodyMatch,
		})
	}

	// Matches and rewrites
	t.Run("Relative path lower, requested path lower", func(t *testing.T) {
		assert("/get", "/get", `"Url":"/xyz"`)
	})

	// Doesn't match and doesn't rewrite
	t.Run("Relative path lower, requested path upper", func(t *testing.T) {
		assert("/get", "/Get", `"Url":"/Get"`)
	})

	// Doesn't match and doesn't rewrite
	t.Run("Relative path upper, requested path lower", func(t *testing.T) {
		assert("/Get", "/get", `"Url":"/get"`)
	})

	// Matches and rewrites
	t.Run("Relative path upper, requested path upper", func(t *testing.T) {
		assert("/Get", "/Get", `"Url":"/xyz"`)
	})
}

func TestValToStr(t *testing.T) {

	example := []interface{}{
		"abc",              // string
		int64(456),         // int64
		12.22,              // float
		float64(123452342), // float64
		"abc,def",          // string url encode
		13,                 // int
	}

	str := valToStr(example)
	expected := "abc,456,12.22,123452342,abc%2Cdef,13"

	if str != expected {
		t.Errorf("expected (%s) got (%s)", expected, str)
	}
}

func TestLoopingUrl(t *testing.T) {
	cases := []struct{ host, expectedHost string }{
		{"__api", "tyk://-api"},
		{"__api__", "tyk://-api-"},
		{"__ api __", "tyk://-api-"},
		{"@api@", "tyk://-api-"},
		{"__ api __ name __", "tyk://-api-name-"},
	}

	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			assert.Equal(t, tc.expectedHost, LoopingUrl(tc.host))
		})
	}
}

func TestReplaceTykVariables(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	installFakeKVStores(t, ts.Gw, map[string]map[string]string{
		"vault": {
			"kv-v2/layer1/layer2/dev": `{"API_KEY": "vault_api_key_value"}`,
			"simplekey":               "simple_vault_value",
		},
		"consul": {
			"path/to/db_password": "consul_db_password_value",
			"anotherkey":          "another_consul_value",
		},
		"secrets": {
			"conf_key": "conf_secret_value",
		},
	})

	t.Setenv("TYK_SECRET_ENV_VAR", "env_var_value")
	t.Setenv("TYK_SECRET_ENV_VAR_WITH_UNDERSCORE", "env_var_underscore_value")

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Vault secret with underscore",
			input:    "$secret_vault.kv-v2/layer1/layer2/dev.API_KEY",
			expected: "vault_api_key_value",
		},
		{
			name:     "Vault secret without underscore",
			input:    "$secret_vault.simplekey",
			expected: "simple_vault_value",
		},
		{
			name:     "Consul secret with underscore",
			input:    "$secret_consul.path/to/db_password",
			expected: "consul_db_password_value",
		},
		{
			name:     "Consul secret without underscore",
			input:    "$secret_consul.anotherkey",
			expected: "another_consul_value",
		},
		{
			name:     "Environment variable",
			input:    "$secret_env.env_var",
			expected: "env_var_value",
		},
		{
			name:     "Environment variable with underscore",
			input:    "$secret_env.env_var_with_underscore",
			expected: "env_var_underscore_value",
		},
		{
			name:     "Mixed string with Vault secret",
			input:    "My API Key is: $secret_vault.kv-v2/layer1/layer2/dev.API_KEY and some other text",
			expected: "My API Key is: vault_api_key_value and some other text",
		},
		{
			name:     "Mixed string with Consul secret",
			input:    "My DB Password is: $secret_consul.path/to/db_password and some other text",
			expected: "My DB Password is: consul_db_password_value and some other text",
		},
		{
			name:     "Multiple secrets of different types",
			input:    "Vault: $secret_vault.simplekey, Consul: $secret_consul.anotherkey, Env: $secret_env.env_var",
			expected: "Vault: simple_vault_value, Consul: another_consul_value, Env: env_var_value",
		},
		{
			name:     "Non-existent Vault secret",
			input:    "$secret_vault.non_existent_key",
			expected: "",
		},
		{
			name:     "Non-existent Consul secret",
			input:    "$secret_consul.another_non_existent_key",
			expected: "",
		},
		{
			name:     "Non-existent environment variable",
			input:    "$secret_env.non_existent_env_var",
			expected: "",
		},
		{
			name:     "Config secret",
			input:    "$secret_conf.conf_key",
			expected: "conf_secret_value",
		},
		{
			name:     "Non-existent config secret",
			input:    "$secret_conf.non_existent_conf_key",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			result := ts.Gw.ReplaceTykVariables(req, tt.input, false)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestReplaceTykVariables_SecretConf(t *testing.T) {
	ts := StartTest(func(conf *config.Config) {
		conf.Secrets = map[string]string{
			"api_token": "conf-token-value",
			"blank":     "",
		}
	})
	defer ts.Close()

	req := httptest.NewRequest("GET", "/", nil)

	t.Run("present key resolves from the promoted secrets store", func(t *testing.T) {
		got := ts.Gw.ReplaceTykVariables(req, "token=$secret_conf.api_token", false)
		assert.Equal(t, "token=conf-token-value", got)
	})

	t.Run("missing key resolves to empty string", func(t *testing.T) {
		got := ts.Gw.ReplaceTykVariables(req, "token=$secret_conf.missing", false)
		assert.Equal(t, "token=", got)
	})

	t.Run("present key with empty value resolves to empty string", func(t *testing.T) {
		// Legacy treated ok-but-empty the same as missing (token → "");
		// resolving "" through the inline store produces the same output.
		got := ts.Gw.ReplaceTykVariables(req, "token=$secret_conf.blank", false)
		assert.Equal(t, "token=", got)
	})
}

func TestReplaceTykVariables_NewSyntax(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	t.Setenv("TYK_SECRET_HOST", "myhost")
	t.Setenv("TYK_SECRET_USER", "alice")
	t.Setenv("TYK_SECRET_PASS", "s3cret")
	t.Setenv("TYK_SECRET_OTHER", "otherval")
	t.Setenv("TYK_SECRET_RAW", "a b/c") // contains chars url.QueryEscape would change

	req := httptest.NewRequest("GET", "/", nil)

	t.Run("kv:// whole-value reference is fully replaced", func(t *testing.T) {
		assert.Equal(t, "myhost", ts.Gw.ReplaceTykVariables(req, "kv://env/host", false))
	})

	t.Run("$kv{} inline token is replaced within a larger string", func(t *testing.T) {
		assert.Equal(t, "https://myhost/v1", ts.Gw.ReplaceTykVariables(req, "https://$kv{env:host}/v1", false))
	})

	t.Run("multiple $kv{} tokens all resolve", func(t *testing.T) {
		assert.Equal(t, "alice:s3cret", ts.Gw.ReplaceTykVariables(req, "$kv{env:user}:$kv{env:pass}", false))
	})

	t.Run("mixed $kv{} and $secret_* — both passes complete", func(t *testing.T) {
		// Pass 1 resolves $kv{env:host}; Pass 2 resolves $secret_env.other.
		got := ts.Gw.ReplaceTykVariables(req, "https://$kv{env:host}/$secret_env.other", false)
		assert.Equal(t, "https://myhost/otherval", got)
	})

	t.Run("malformed kv:// reference is left unchanged, not emptied", func(t *testing.T) {
		in := "kv://no-path-separator"
		assert.Equal(t, in, ts.Gw.ReplaceTykVariables(req, in, false),
			"a Pass 1 resolve error leaves the input as-is (unlike $secret_* which empties)")
	})

	t.Run("KV values are not URL-encoded even when escape=true", func(t *testing.T) {
		got := ts.Gw.ReplaceTykVariables(req, "$kv{env:raw}", true)
		assert.Equal(t, "a b/c", got,
			"Pass 1 completes before the escape logic, so KV values are never URL-encoded")
	})
}

func TestReplaceTykVariablesFileSecret(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "api-key")
	require.NoError(t, os.WriteFile(secretFile, []byte("file-secret-value\n"), 0600))

	pemFile := filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(pemFile, []byte("-----BEGIN CERT-----\nABC\n-----END CERT-----\n"), 0600))

	// No base_path configured — file:// resolution is disabled, so $secret_file.
	// references resolve to an empty string while other providers are unaffected.
	t.Run("no base_path", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		t.Setenv("TYK_SECRET_TEST_FILE_KV_VAR", "env-test-val")

		tests := []struct {
			name     string
			input    string
			expected string
		}{
			{
				name:     "absolute $secret_file. rejected, resolves to empty",
				input:    "$secret_file." + secretFile,
				expected: "",
			},
			{
				name:     "relative $secret_file. rejected, resolves to empty",
				input:    "$secret_file.api-key",
				expected: "",
			},
			{
				name:     "non-existent file resolves to empty string",
				input:    "$secret_file./nonexistent/path/file",
				expected: "",
			},
			{
				name:     "other secret providers unaffected; file resolves to empty",
				input:    "env=$secret_env.TEST_FILE_KV_VAR file=$secret_file." + secretFile,
				expected: "env=env-test-val file=",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := httptest.NewRequest("GET", "/", nil)
				result := ts.Gw.ReplaceTykVariables(req, tt.input, false)
				assert.Equal(t, tt.expected, result)
			})
		}
	})

	t.Run("with base_path configured", func(t *testing.T) {
		ts := StartTest(func(conf *config.Config) {
			conf.KV.File.BasePath = dir
		})
		defer ts.Close()

		t.Run("resolves relative key under base_path", func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			result := ts.Gw.ReplaceTykVariables(req, "$secret_file.api-key", false)
			assert.Equal(t, "file-secret-value", result)
		})

		t.Run("multi-line PEM resolved under base_path", func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			result := ts.Gw.ReplaceTykVariables(req, "$secret_file.cert.pem", false)
			assert.Equal(t, "-----BEGIN CERT-----\nABC\n-----END CERT-----", result)
		})

		t.Run("not URL-encoded when escape=true", func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			result := ts.Gw.ReplaceTykVariables(req, "$secret_file.api-key", true)
			assert.Equal(t, "file-secret-value", result)
			assert.NotContains(t, result, "%")
		})

		t.Run("absolute path rejected when base_path is set", func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			result := ts.Gw.ReplaceTykVariables(req, "$secret_file."+secretFile, false)
			assert.Equal(t, "", result)
		})

		t.Run("dotdot traversal rejected — resolves to empty string", func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			result := ts.Gw.ReplaceTykVariables(req, "$secret_file../etc/passwd", false)
			assert.Equal(t, "", result)
		})
	})
}

func TestURLRewriteMiddleware_CheckHostRewrite(t *testing.T) {
	type args struct {
		oldPath   string
		newTarget string
	}

	tests := []struct {
		name          string
		args          args
		errExpected   bool
		retainHostVal interface{}
	}{
		{
			name: "no host rewrite",
			args: args{
				oldPath:   "/hello",
				newTarget: "/status",
			},
			errExpected:   false,
			retainHostVal: nil,
		},
		{
			name: "invalid new path",
			args: args{
				oldPath:   "/hello",
				newTarget: "http:// example.com/status",
			},
			errExpected:   true,
			retainHostVal: nil,
		},
		{
			name: "host rewrite",
			args: args{
				oldPath:   "/hello",
				newTarget: "http://example.com/status",
			},
			errExpected:   false,
			retainHostVal: true,
		},
		{
			name: "scheme in oldPath - host rewrite",
			args: args{
				oldPath:   "http://tyk-gateway/hello",
				newTarget: "http://example.com/status",
			},
			errExpected:   false,
			retainHostVal: true,
		},
		{
			name: "scheme in oldPath - no host rewrite",
			args: args{
				oldPath:   "http://tyk-gateway/hello",
				newTarget: "/status",
			},
			errExpected:   false,
			retainHostVal: nil,
		},
		{
			name: "same host for new and old URL",
			args: args{
				oldPath:   "http://tyk-gateway/hello",
				newTarget: "http://tyk-gateway/status",
			},
			errExpected:   false,
			retainHostVal: nil,
		},
		{
			name: "invalid old URL",
			args: args{
				oldPath:   "http://tyk gateway/hello",
				newTarget: "http://tyk-gateway/status",
			},
			errExpected:   true,
			retainHostVal: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &URLRewriteMiddleware{BaseMiddleware: &BaseMiddleware{}}
			r := &http.Request{}
			err := m.CheckHostRewrite(tt.args.oldPath, tt.args.newTarget, r)
			assert.Equal(t, tt.errExpected, err != nil)
			assert.Equal(t, tt.retainHostVal, r.Context().Value(ctx.RetainHost))
		})
	}
}

// TestReplaceTykVariables_EscapeBySource checks which values are query-escaped
// when escaping is requested. A $tyk_context value can come from the request,
// so it is always escaped. A $tyk_meta value is set by the operator, so it is
// inserted as is when it is an absolute http or https URL with a host.
func TestReplaceTykVariables_EscapeBySource(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	tests := []struct {
		name   string
		input  string
		value  string
		escape bool
		want   string
	}{
		{"context value with http prefix and query", "/seg/$tyk_context.val", "http-evil?admin=true", true, "/seg/http-evil%3Fadmin%3Dtrue"},
		{"context absolute http URL", "$tyk_context.val", "http://evil.example/x", true, "http%3A%2F%2Fevil.example%2Fx"},
		{"context absolute https URL", "$tyk_context.val", "https://evil.example", true, "https%3A%2F%2Fevil.example"},
		{"context value without http prefix", "/seg/$tyk_context.val", "x-evil?admin=true", true, "/seg/x-evil%3Fadmin%3Dtrue"},
		{"context value when escaping is off", "$tyk_context.val", "http://evil.example/?a=b", false, "http://evil.example/?a=b"},
		{"meta absolute http URL with query", "$tyk_meta.val", "http://backend:8080/v1?tenant=acme", true, "http://backend:8080/v1?tenant=acme"},
		{"meta absolute https URL", "$tyk_meta.val/path", "https://backend", true, "https://backend/path"},
		{"meta absolute URL with upper-case scheme", "$tyk_meta.val", "HTTP://backend:8080", true, "HTTP://backend:8080"},
		{"meta value with http prefix and query", "/seg/$tyk_meta.val", "http-evil?admin=true", true, "/seg/http-evil%3Fadmin%3Dtrue"},
		{"meta http URL without host", "$tyk_meta.val", "http:/no-host", true, "http%3A%2Fno-host"},
		{"meta URL with another scheme", "$tyk_meta.val", "ftp://backend/file", true, "ftp%3A%2F%2Fbackend%2Ffile"},
		{"meta scheme-relative URL", "$tyk_meta.val", "//backend/v1", true, "%2F%2Fbackend%2Fv1"},
		{"meta plain value", "/seg/$tyk_meta.val", "acme corp", true, "/seg/acme+corp"},
		{"meta value when escaping is off", "$tyk_meta.val", "http-evil?admin=true", false, "http-evil?admin=true"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			ctxSetData(req, map[string]interface{}{"val": tt.value})
			ctxSetSession(req, &user.SessionState{
				MetaData: map[string]interface{}{"val": tt.value},
			}, false, ts.Gw.GetConfig().HashKeys)

			assert.Equal(t, tt.want, ts.Gw.ReplaceTykVariables(req, tt.input, tt.escape))
		})
	}
}

// TestURLRewrite_EscapeBySource sends real requests through the Gateway. It
// checks that a client can't add a query string or pick the upstream host
// through a trigger capture, and that a full URL in key metadata still routes.
func TestURLRewrite_EscapeBySource(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	var otherHostHits int32
	otherHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&otherHostHits, 1)
		if _, err := w.Write([]byte(`{"other_host":true}`)); err != nil {
			t.Errorf("other host could not write its response: %v", err)
		}
	}))
	defer otherHost.Close()

	// upstreamURL reads the URL that the default test upstream received.
	upstreamURL := func(t *testing.T, body []byte) *url.URL {
		t.Helper()
		var resp TestHttpResponse
		require.NoError(t, json.Unmarshal(body, &resp), "response did not come from the API's upstream: %s", body)
		u, err := url.Parse(resp.Url)
		require.NoError(t, err)
		return u
	}

	triggerAPI := func(rewriteTo string) {
		ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.Proxy.ListenPath = "/"
			spec.UseKeylessAccess = true
			UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
				v.ExtendedPaths.URLRewrite = []apidef.URLRewriteMeta{{
					Path:         "/inject",
					Method:       http.MethodGet,
					MatchPattern: "/inject",
					RewriteTo:    "/no-trigger",
					Triggers: []apidef.RoutingTrigger{{
						On: apidef.Any,
						Options: apidef.RoutingTriggerOptions{
							HeaderMatches: map[string]apidef.StringRegexMap{
								"x-test": {MatchPattern: ".+"},
							},
						},
						RewriteTo: rewriteTo,
					}},
				}}
			})
		})
	}

	t.Run("trigger capture with http prefix adds no query parameter", func(t *testing.T) {
		triggerAPI("/seg/$tyk_context.trigger-0-X-Test-0")

		_, _ = ts.Run(t, test.TestCase{
			Path:    "/inject",
			Headers: map[string]string{"x-test": "http-evil?admin=true"},
			Code:    http.StatusOK,
			BodyMatchFunc: func(body []byte) bool {
				u := upstreamURL(t, body)
				assert.Empty(t, u.RawQuery, "upstream received a query string")
				assert.Contains(t, u.String(), "http-evil%3Fadmin%3Dtrue")
				return true
			},
		})
	})

	t.Run("trigger capture without http prefix is escaped as before", func(t *testing.T) {
		triggerAPI("/seg/$tyk_context.trigger-0-X-Test-0")

		_, _ = ts.Run(t, test.TestCase{
			Path:    "/inject",
			Headers: map[string]string{"x-test": "x-evil?admin=true"},
			Code:    http.StatusOK,
			BodyMatchFunc: func(body []byte) bool {
				u := upstreamURL(t, body)
				assert.Empty(t, u.RawQuery, "upstream received a query string")
				assert.Contains(t, u.String(), "x-evil%3Fadmin%3Dtrue")
				return true
			},
		})
	})

	t.Run("trigger capture at the start of rewrite_to is not loaded", func(t *testing.T) {
		triggerAPI("$tyk_context.trigger-0-X-Test-0")
		atomic.StoreInt32(&otherHostHits, 0)

		_, _ = ts.Run(t, test.TestCase{
			Path:    "/inject",
			Headers: map[string]string{"x-test": otherHost.URL},
			Code:    http.StatusNotFound,
		})
		assert.Zero(t, atomic.LoadInt32(&otherHostHits), "request reached the host named in the header")
	})

	metaAPI := func(rewriteTo, target string) string {
		spec := ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.Proxy.ListenPath = "/"
			spec.UseKeylessAccess = false
			UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
				v.ExtendedPaths.URLRewrite = []apidef.URLRewriteMeta{{
					Path:         "/meta",
					Method:       http.MethodGet,
					MatchPattern: "/meta",
					RewriteTo:    rewriteTo,
				}}
			})
		})[0]

		_, key := ts.CreateSession(func(s *user.SessionState) {
			s.AccessRights = map[string]user.AccessDefinition{
				spec.APIID: {APIName: spec.Name, APIID: spec.APIID, Versions: []string{"v1"}},
			}
			s.OrgID = spec.OrgID
			s.MetaData = map[string]interface{}{"target": target}
		})
		return key
	}

	t.Run("metadata with an absolute URL still rewrites the host", func(t *testing.T) {
		key := metaAPI("$tyk_meta.target/meta", otherHost.URL)
		atomic.StoreInt32(&otherHostHits, 0)

		_, _ = ts.Run(t, test.TestCase{
			Path:      "/meta",
			Headers:   map[string]string{"Authorization": key},
			Code:      http.StatusOK,
			BodyMatch: `"other_host":true`,
		})
		assert.Equal(t, int32(1), atomic.LoadInt32(&otherHostHits))
	})

	t.Run("metadata with http prefix but no host is escaped", func(t *testing.T) {
		key := metaAPI("/seg/$tyk_meta.target", "http-evil?admin=true")

		_, _ = ts.Run(t, test.TestCase{
			Path:    "/meta",
			Headers: map[string]string{"Authorization": key},
			Code:    http.StatusOK,
			BodyMatchFunc: func(body []byte) bool {
				u := upstreamURL(t, body)
				assert.Empty(t, u.RawQuery, "upstream received a query string")
				assert.Contains(t, u.String(), "http-evil%3Fadmin%3Dtrue")
				return true
			},
		})
	})

	t.Run("body transform escapes context values with http prefix", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.Proxy.ListenPath = "/"
			spec.UseKeylessAccess = true
			spec.EnableContextVars = true
			UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
				v.ExtendedPaths.Transform = []apidef.TemplateMeta{{
					Path:   "/transform",
					Method: http.MethodPost,
					TemplateData: apidef.TemplateData{
						Input:          apidef.RequestJSON,
						Mode:           apidef.UseBlob,
						TemplateSource: base64.StdEncoding.EncodeToString([]byte(`{"value":"$tyk_context.headers_X_Test"}`)),
					},
				}}
			})
		})

		_, _ = ts.Run(t, test.TestCase{
			Method:  http.MethodPost,
			Path:    "/transform",
			Data:    `{}`,
			Headers: map[string]string{"x-test": "http-evil?admin=true"},
			Code:    http.StatusOK,
			BodyMatchFunc: func(body []byte) bool {
				var resp TestHttpResponse
				require.NoError(t, json.Unmarshal(body, &resp))
				assert.Equal(t, `{"value":"http-evil%3Fadmin%3Dtrue"}`, resp.Body)
				return true
			},
		})
	})
}
