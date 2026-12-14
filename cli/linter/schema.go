package linter

import _ "embed"

// ConfigSchema is the JSON schema for the gateway configuration file
// (schema.json in this directory), embedded so it can be used at runtime
// without depending on the working directory.
//
//go:embed schema.json
var ConfigSchema []byte
