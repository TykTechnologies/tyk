//go:build !remoteconfig

package gateway

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/test"
)

// Release builds must not expose the test-only remote config endpoint, even
// when the environment asks for it.
func TestRemoteConfig_NotCompiledIn(t *testing.T) {
	t.Setenv("TYK_GW_REMOTECONFIG_ENABLED", "true")

	ts := StartTest(nil)
	defer ts.Close()

	for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
		_, _ = ts.Run(t, test.TestCase{
			Method:    method,
			Path:      "/tyk/remote_config",
			AdminAuth: true,
			Data:      `{"enable_jsvm":true}`,
			Code:      http.StatusNotFound,
		})
	}
	assert.False(t, ts.Gw.GetConfig().EnableJSVM)

	conf := config.Config{Secret: "s"}
	assert.Equal(t, conf, ts.Gw.remoteConfigStartup(conf), "start-up hook is a no-op")
}
