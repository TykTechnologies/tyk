package remoteconfig

import (
	"sort"
	"strings"
)

// Class says whether a configuration field can be applied by an in-process
// reload (Hot) or is only read during start-up (Cold).
type Class int

const (
	// Cold fields are read once while the gateway starts. Changing them needs
	// a restart, so the endpoint rejects them with 422 restart_required.
	Cold Class = iota
	// Hot fields are read on every request through Gateway.GetConfig, or
	// through APISpec.GlobalConfig, which is rebuilt when APIs reload.
	Hot
)

func (c Class) String() string {
	if c == Hot {
		return "hot"
	}
	return "cold"
}

// gatewayClasses classifies every top-level key of config.Config, plus a few
// nested keys whose class differs from their parent. The longest matching
// path wins.
//
// A field is Hot only when it is verifiably read per request or rebuilt on
// reload. Anything else is Cold: rejecting a change is safer than accepting
// one that silently does not take effect. TestGatewayClassesCoverConfig fails
// when a new top-level key is added without being classified here.
var gatewayClasses = map[string]Class{
	// Listeners, identity and process.
	"hostname":                           Cold, // host-restricts the control API; a change could lock the client out
	"listen_address":                     Cold,
	"listen_port":                        Cold,
	"control_api_hostname":               Cold,
	"control_api_port":                   Cold,
	"secret":                             Cold,
	"node_secret":                        Cold,
	"pid_file_location":                  Cold,
	"ports_whitelist":                    Cold,
	"disable_ports_whitelist":            Cold,
	"health_check_endpoint_name":         Cold,
	"readiness_check_endpoint_name":      Cold,
	"graceful_shutdown_timeout_duration": Cold,
	"graceful_shutdown_delay_seconds":    Cold,
	"enable_http_profiler":               Cold,
	"enable_config_inspection":           Cold,
	"track_404_logs":                     Cold,
	"cloud":                              Cold,
	"disable_auto_max_procs":             Cold,

	// Security and TLS.
	"security":                                 Cold,
	"external_services":                        Cold,
	"http_server_options":                      Cold,
	"http_server_options.enable_websockets":    Hot, // read per request via GetConfig
	"http_server_options.enable_strict_routes": Hot, // read when routes are rebuilt on reload
	"allow_insecure_configs":                   Hot,
	"public_key_path":                          Cold,
	"allow_remote_config":                      Hot,
	"ssl_force_common_name_check":              Hot,
	"jwt_ssl_insecure_skip_verify":             Hot,

	// Storage and data planes.
	"storage":                         Cold,
	"cache_storage":                   Cold,
	"enable_separate_cache_store":     Cold,
	"analytics_storage":               Cold,
	"enable_separate_analytics_store": Cold,
	"slave_options":                   Cold,
	"use_db_app_configs":              Cold,
	"db_app_conf_options":             Cold,
	"disable_dashboard_zeroconf":      Cold,
	"management_node":                 Cold,
	"auth_override":                   Cold,
	"suppress_redis_signal_reload":    Cold,
	"reload_interval":                 Cold,
	"suppress_default_org_store":      Cold,
	"resource_sync":                   Cold,
	"kv":                              Cold,
	"secrets":                         Cold,

	// API and policy loading. app_path is re-read on every reload; policies
	// are rewritten at start-up in dashboard mode, so they stay cold.
	"app_path":                           Hot,
	"policies":                           Cold,
	"template_path":                      Cold,
	"oas_config":                         Hot,
	"enable_custom_domains":              Cold,
	"service_discovery":                  Cold,
	"enable_bundle_downloader":           Cold,
	"bundle_base_url":                    Cold,
	"bundle_insecure_skip_verify":        Cold,
	"skip_verify_existing_plugin_bundle": Cold,
	"coprocess_options":                  Cold,
	"middleware_path":                    Cold,
	"tyk_js_path":                        Cold,
	"enable_jsvm":                        Hot,
	"jsvm_timeout":                       Hot,
	"disable_virtual_path_blobs":         Hot,
	"ignore_endpoint_case":               Hot,
	"ignore_canonical_mime_header_key":   Hot,
	"streaming":                          Cold,
	"labs":                               Cold,
	"jwks":                               Cold,

	// Keys, sessions and auth.
	"hash_keys":                                Cold,
	"hash_key_function":                        Cold,
	"basic_auth_hash_key_function":             Cold,
	"hash_key_function_fallback":               Cold,
	"disable_key_actions_by_username":          Cold,
	"enable_hashed_keys_listing":               Hot,
	"min_token_length":                         Hot,
	"allow_master_keys":                        Hot,
	"enable_key_logging":                       Hot,
	"local_session_cache":                      Cold,
	"force_global_session_lifetime":            Hot,
	"session_lifetime_respects_key_expiration": Hot,
	"global_session_lifetime":                  Hot,
	"oauth_refresh_token_expire":               Hot,
	"oauth_token_expire":                       Hot,
	"oauth_token_expired_retain_period":        Cold,
	"oauth_redirect_uri_separator":             Hot,
	"oauth_error_status_code":                  Hot,

	// Rate limiting and quotas. The session limiter copies the config once in
	// startDRL, so its settings are cold.
	"enable_fixed_window_rate_limiter":      Cold,
	"enable_redis_rolling_limiter":          Cold,
	"enable_sentinel_rate_limiter":          Cold,
	"enable_rate_limit_smoothing":           Cold,
	"enable_non_transactional_rate_limiter": Cold,
	"drl_notification_frequency":            Cold,
	"drl_threshold":                         Cold,
	"drl_enable_sentinel_rate_limiter":      Cold,
	"rate_limit_response_headers":           Cold,
	"legacy_enable_allowance_countdown":     Cold,
	"enforce_org_data_age":                  Hot,
	"enforce_org_data_detail_logging":       Hot,
	"enforce_org_quotas":                    Hot,
	"experimental_process_org_off_thread":   Cold,
	"monitor":                               Cold,
	// Development build (dev tag) rate limiter switches.
	"enable_leaky_bucket_rate_limiter":   Cold,
	"enable_token_bucket_rate_limiter":   Cold,
	"enable_sliding_window_rate_limiter": Cold,
	"enable_rate_limiter_storage":        Cold,
	"rate_limiter_storage":               Cold,

	// Upstream proxying. Transports are rebuilt when APIs reload.
	"max_idle_connections":                   Cold,
	"max_idle_connections_per_host":          Cold,
	"max_conn_time":                          Cold,
	"close_connections":                      Hot,
	"proxy_ssl_insecure_skip_verify":         Hot,
	"proxy_enable_http2":                     Hot,
	"proxy_ssl_min_version":                  Hot,
	"proxy_ssl_max_version":                  Hot,
	"proxy_ssl_ciphers":                      Hot,
	"proxy_default_timeout":                  Hot,
	"proxy_ssl_disable_renegotiation":        Hot,
	"proxy_close_connections":                Hot,
	"apply_strip_listen_path_to_url_rewrite": Hot,
	"version_header":                         Hot,
	"hide_generator_header":                  Hot,

	// Uptime, health and DNS.
	"uptime_tests":   Cold,
	"health_check":   Cold,
	"liveness_check": Cold,
	"dns_cache":      Cold,

	// Regexp cache.
	"disable_regexp_cache":       Cold,
	"regexp_cache_expire":        Cold,
	"regexp_cache_max_entries":   Cold,
	"disable_regexp_cache_bound": Cold,

	// Analytics, logging and observability.
	"enable_analytics":         Cold,
	"analytics_config":         Cold,
	"log_level":                Cold,
	"log_format":               Cold,
	"access_logs":              Cold,
	"tracing":                  Cold,
	"opentelemetry":            Cold,
	"newrelic":                 Cold,
	"use_redis_log":            Cold,
	"use_sentry":               Cold,
	"sentry_code":              Cold,
	"sentry_log_level":         Cold,
	"use_syslog":               Cold,
	"syslog_transport":         Cold,
	"syslog_network_addr":      Cold,
	"use_graylog":              Cold,
	"graylog_network_addr":     Cold,
	"use_logstash":             Cold,
	"logstash_transport":       Cold,
	"logstash_network_addr":    Cold,
	"statsd_connection_string": Cold,
	"statsd_prefix":            Cold,

	// Events and errors. error_overrides is recompiled on apply.
	"event_handlers":         Cold,
	"event_trigers_defunct":  Cold,
	"event_triggers_defunct": Cold,
	"override_messages":      Cold,
	"error_overrides":        Hot,

	// Unsafe opt-ins, read where they apply.
	"allow_unsafe_policy_ids":                    Hot,
	"allow_unsafe_webhook_template_paths":        Hot,
	"allow_unsafe_api_ids":                       Hot,
	"allow_unsafe_body_transform_template_paths": Hot,
	"allow_unsafe_idp_missing_issuer":            Hot,
	"allow_unsafe_websocket_origin":              Hot,
}

// GatewayClass returns the class of a dotted config path using the longest
// classified prefix. Unclassified paths are Cold.
func GatewayClass(path string) Class {
	best, class := -1, Cold
	for p, c := range gatewayClasses {
		if hasPathPrefix(path, p) && len(p) > best {
			best, class = len(p), c
		}
	}
	return class
}

// ColdPaths returns the paths that a reload cannot apply.
func ColdPaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		if GatewayClass(p) == Cold {
			out = append(out, p)
		}
	}
	return out
}

// unclassifiedKeys returns the given top-level keys that have no class.
func unclassifiedKeys(keys []string) []string {
	var out []string
	for _, k := range keys {
		if _, ok := gatewayClasses[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// hotNestedPaths returns the classified Hot paths below a top-level key.
func hotNestedPaths(top string) []string {
	var out []string
	for p, c := range gatewayClasses {
		if c == Hot && strings.HasPrefix(p, top+".") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
