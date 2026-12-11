package kv

import (
	consulapi "github.com/hashicorp/consul/api"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/crypto"
)

// Consul is an implementation of a KV store which uses Consul as it's backend
type Consul struct {
	store *consulapi.KV
}

// NewConsul returns a configured consul KV store adapter
func NewConsul(conf config.ConsulConfig) (Store, error) {
	return newConsul(conf)
}

func (c *Consul) Store() *consulapi.KV {
	return c.store
}

func (c *Consul) Get(key string) (string, error) {
	pair, _, err := c.store.Get(key, nil)
	if err != nil {
		return "", err
	}

	if pair == nil {
		return "", ErrKeyNotFound
	}

	return string(pair.Value), nil
}

func (c *Consul) Put(key string, value string) error {
	kv := c.store

	p := &consulapi.KVPair{
		Key:   key,
		Value: []byte(value),
	}

	_, err := kv.Put(p, nil)
	return err
}

func newConsul(conf config.ConsulConfig) (Store, error) {
	defaultCfg := consulapi.DefaultConfig()

	if conf.Address != "" {
		defaultCfg.Address = conf.Address
	}

	if conf.Scheme != "" {
		defaultCfg.Scheme = conf.Scheme
	}

	if conf.Datacenter != "" {
		defaultCfg.Datacenter = conf.Datacenter
	}

	if conf.HttpAuth.Username != "" {
		defaultCfg.HttpAuth.Username = conf.HttpAuth.Username
	}

	if conf.HttpAuth.Password != "" {
		defaultCfg.HttpAuth.Password = conf.HttpAuth.Password
	}

	if conf.WaitTime != 0 {
		defaultCfg.WaitTime = conf.WaitTime
	}

	if conf.Token != "" {
		defaultCfg.Token = conf.Token
	}

	if conf.TLSConfig.Address != "" {
		defaultCfg.TLSConfig.Address = conf.TLSConfig.Address
	}

	if conf.TLSConfig.CertFile != "" {
		defaultCfg.TLSConfig.CertFile = conf.TLSConfig.CertFile
	}

	if conf.TLSConfig.CAFile != "" {
		defaultCfg.TLSConfig.CAFile = conf.TLSConfig.CAFile
	}

	if conf.TLSConfig.InsecureSkipVerify {
		defaultCfg.TLSConfig.InsecureSkipVerify = conf.TLSConfig.InsecureSkipVerify
	}

	if err := applyLegacyTLSDefaults(defaultCfg); err != nil {
		return nil, err
	}

	client, err := consulapi.NewClient(defaultCfg)
	if err != nil {
		return nil, err
	}

	return &Consul{
		store: client.KV(),
	}, nil
}

// applyLegacyTLSDefaults sets the legacy cipher suites on the TLS config of the
// client's transport when legacy_tls_defaults is on, because the Consul settings
// have no cipher list. consulapi.NewClient builds that TLS config from
// cfg.TLSConfig only when the transport has none, so it is built here the same
// way first.
func applyLegacyTLSDefaults(cfg *consulapi.Config) error {
	if !crypto.LegacyTLSDefaults() || cfg.Transport == nil {
		return nil
	}

	if cfg.Transport.TLSClientConfig == nil {
		tlsClientConfig, err := consulapi.SetupTLSConfig(&cfg.TLSConfig)
		if err != nil {
			return err
		}

		cfg.Transport.TLSClientConfig = tlsClientConfig
	}

	crypto.ClientTLSDefaults(cfg.Transport.TLSClientConfig)

	return nil
}
