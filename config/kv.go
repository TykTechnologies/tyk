// This file is the storage/kv integration seam: legacy config-block promotion
// (buildKVConfig), the load + registry bootstrap path (LoadAndInitKVRegistry),
// and the local-only registry for callers that bypass it (NewLocalKVRegistry).

package config

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/storage/kv"
	"github.com/TykTechnologies/storage/kv/providers/consul"
	"github.com/TykTechnologies/storage/kv/providers/vault"
	"github.com/TykTechnologies/storage/kv/registry"

	"github.com/TykTechnologies/tyk/internal/crypto"
)

// KVFactories returns provider factories to add to the registry's own ones,
// built with opts. The gateway passes its enterprise providers this way.
type KVFactories func(opts ...kv.FactoryOption) map[kv.ProviderType]kv.ProviderFactory

type kvLogger struct{ l *logrus.Logger }

func (a kvLogger) Warn(msg string, fields map[string]any)  { a.l.WithFields(fields).Warn(msg) }
func (a kvLogger) Debug(msg string, fields map[string]any) { a.l.WithFields(fields).Debug(msg) }
func (a kvLogger) Error(msg string, fields map[string]any) { a.l.WithFields(fields).Error(msg) }

// NewLocalKVRegistry builds a registry containing ONLY the local stores
// (env, file, secrets) promoted from conf — no network, no kv.stores parsing,
// no resolution. It is the registry a caller uses when it has an in-memory
// config but must not go through LoadAndInitKVRegistry (the gateway's test-mode
// construction path).
func NewLocalKVRegistry(ctx context.Context, conf *Config) (*registry.Registry, error) {
	all := buildKVConfig(conf)

	local := make(map[string]kv.StoreConfig, len(all))
	for name, sc := range all {
		if sc.Type.IsLocal() {
			local[name] = sc
		}
	}

	return registry.NewFromConfig(
		ctx,
		nil,
		registry.WithDefaultStores(local),
		registry.WithInitLogger(kvLogger{l: log.AsLogrus()}),
	)
}

// LoadAndInitKVRegistry runs Load, then builds the KV registry from the config's
// store blocks. It does NOT resolve references in the config — individual fields
// (secrets, certificates) are resolved later at their point of consumption
// (afterConfSetup / per-API). The caller owns the returned registry and its Close.
func LoadAndInitKVRegistry(
	ctx context.Context,
	paths []string,
	conf *Config,
	factories KVFactories,
) (*registry.Registry, error) {
	err := Load(paths, conf)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	//nolint:gosec // G117: config intentionally serialized for the KV registry; not logged
	marshaledBytes, err := json.Marshal(conf)
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}

	r, err := registry.NewFromConfig(
		ctx,
		marshaledBytes,
		registry.WithDefaultStores(buildKVConfig(conf)),
		registry.WithFactories(kvFactories(factories, kvFactoryOptions(conf)...)),
		registry.WithInitLogger(kvLogger{l: log.AsLogrus()}),
	)
	if err != nil {
		return nil, fmt.Errorf("initialize KV registry: %w", err)
	}

	return r, nil
}

// kvFactoryOptions returns the options of the provider factories for conf. The
// registry is built before the gateway applies the config, so legacy_tls_defaults
// is read from conf, not from the process-wide setting.
func kvFactoryOptions(conf *Config) []kv.FactoryOption {
	if !conf.LegacyTLSDefaultsEnabled() {
		return nil
	}

	// The KV store settings have no cipher list, so legacy_tls_defaults applies.
	return []kv.FactoryOption{kv.WithTLSCipherSuites(crypto.LegacyCipherSuites())}
}

// kvFactories returns the factories to register on top of the registry's own:
// with opts, the Vault and Consul factories rebuilt with them, then the ones
// extra returns. It returns nil when there is nothing to add.
func kvFactories(extra KVFactories, opts ...kv.FactoryOption) map[kv.ProviderType]kv.ProviderFactory {
	all := make(map[kv.ProviderType]kv.ProviderFactory)

	if len(opts) > 0 {
		all[kv.Vault] = vault.NewFactory(opts...)
		all[kv.Consul] = consul.NewFactory(opts...)
	}

	if extra != nil {
		maps.Copy(all, extra(opts...))
	}

	if len(all) == 0 {
		return nil
	}

	return all
}

// buildKVConfig translates the legacy tyk.conf KV blocks (vault, consul, file,
// secrets) into the store map the storage/kv library understands.
func buildKVConfig(cfg *Config) map[string]kv.StoreConfig {
	stores := make(map[string]kv.StoreConfig)

	// prefix+uppercase reproduces the legacy os.Getenv("TYK_SECRET_" + ToUpper(key)).
	// Every json.Marshal here takes static scalars and cannot fail — err is discarded.
	//nolint:errcheck
	envCfg, _ := json.Marshal(map[string]any{
		"prefix":    "TYK_SECRET_",
		"uppercase": true,
	})
	stores["env"] = kv.StoreConfig{
		Type:   kv.Env,
		Config: envCfg,
	}

	// Marshaling a plain struct of scalars (cfg.KV.File) cannot fail — err is discarded.
	//nolint:errcheck
	fileCfg, _ := json.Marshal(cfg.KV.File)
	stores["file"] = kv.StoreConfig{
		Type:   kv.File,
		Config: fileCfg,
	}

	// Names "secrets" so legacy secrets:// references route here; values are literal.
	if len(cfg.Secrets) > 0 {
		//nolint:errcheck
		data, _ := json.Marshal(map[string]any{
			"data": cfg.Secrets,
		})

		stores["secrets"] = kv.StoreConfig{
			Type:   kv.Inline,
			Config: data,
		}
	}

	// vault and consul stay Required:false — legacy warn-and-continue: an unreachable
	// backend at startup logs a warning, it must not abort the gateway.
	if cfg.KV.Vault.Address != "" || cfg.KV.Vault.Token != "" {
		stores["vault"] = kv.StoreConfig{Type: kv.Vault, Config: marshalVaultConfig(cfg.KV.Vault)}
	}

	if cfg.KV.Consul.Address != "" {
		stores["consul"] = kv.StoreConfig{Type: kv.Consul, Config: marshalConsulConfig(cfg.KV.Consul)}
	}

	return stores

}

// marshalVaultConfig serializes VaultConfig, converting Timeout (a time.Duration,
// which marshals as int64 ns) to the "5s" string the vault provider expects.
func marshalVaultConfig(v VaultConfig) json.RawMessage {
	cfg := struct {
		Address      string `json:"address"`
		AgentAddress string `json:"agent_address"`
		Token        string `json:"token"`
		MaxRetries   int    `json:"max_retries"`
		Timeout      string `json:"timeout"`
		KVVersion    int    `json:"kv_version"`
	}{
		Address:      v.Address,
		AgentAddress: v.AgentAddress,
		Token:        v.Token,
		MaxRetries:   v.MaxRetries,
		Timeout:      v.Timeout.String(),
		KVVersion:    v.KVVersion,
	}
	// Marshaling a flat struct of scalars/strings cannot fail — err is discarded.
	//nolint:errcheck
	b, _ := json.Marshal(cfg)

	return b
}

// marshalConsulConfig serializes ConsulConfig, converting WaitTime (a time.Duration,
// which marshals as int64 ns) to the "5s" string the consul provider expects.
func marshalConsulConfig(c ConsulConfig) json.RawMessage {
	type alias ConsulConfig

	// Marshaling a flat struct of scalars/strings cannot fail — err is discarded.
	//nolint:errcheck
	b, _ := json.Marshal(struct {
		alias
		WaitTime string `json:"wait_time"`
	}{
		alias:    alias(c),
		WaitTime: c.WaitTime.String(),
	})

	return b
}
