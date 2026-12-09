//go:build ee || dev

package gateway

import (
	"github.com/TykTechnologies/storage/kv"
	"github.com/TykTechnologies/storage/kv/providers/aws"
	"github.com/TykTechnologies/storage/kv/providers/azure"
	"github.com/TykTechnologies/storage/kv/providers/gcp"
)

func enterpriseKVFactories(opts ...kv.FactoryOption) map[kv.ProviderType]kv.ProviderFactory {
	factories := make(map[kv.ProviderType]kv.ProviderFactory)

	factories[kv.AWS] = aws.NewFactory(opts...)
	factories[kv.Azure] = azure.NewFactory(opts...)
	// GCP Secret Manager only connects to Google addresses, which offer ECDHE, so
	// it takes no options.
	factories[kv.GCP] = gcp.NewFactory()

	return factories
}
