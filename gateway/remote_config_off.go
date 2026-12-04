//go:build !remoteconfig

package gateway

import (
	"github.com/gorilla/mux"

	"github.com/TykTechnologies/tyk/config"
)

// remoteConfigState is empty in builds without the remoteconfig tag: the
// test-only remote config endpoint is not compiled into release binaries.
type remoteConfigState struct{}

// loadRemoteConfigEndpoints is a no-op without the remoteconfig build tag.
func (gw *Gateway) loadRemoteConfigEndpoints(*mux.Router) {}

// remoteConfigStartup is a no-op without the remoteconfig build tag.
func (gw *Gateway) remoteConfigStartup(conf config.Config) config.Config {
	return conf
}
