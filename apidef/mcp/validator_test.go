package mcp

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/buger/jsonparser"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
)

func getStrPointer(str string) *string {
	return &str
}

// newMCPValidatorTestOAS returns a fresh OAS document carrying ext. Each call
// has its own extensions map, so parallel subtests never share one.
func newMCPValidatorTestOAS(ext *oas.XTykAPIGateway) oas.OAS {
	doc := oas.OAS{
		T: openapi3.T{
			OpenAPI: "3.0.3",
			Info:    &openapi3.Info{},
			Paths:   openapi3.NewPaths(),
		},
	}
	doc.SetTykExtension(ext)
	return doc
}

func TestValidateMCPObject(t *testing.T) {
	t.Parallel()

	validXTykAPIGateway := oas.XTykAPIGateway{
		Info: oas.Info{
			Name: "mcp-api",
			State: oas.State{
				Active: true,
			},
		},
		Server: oas.Server{
			ListenPath: oas.ListenPath{
				Value: "/mcp-api",
			},
		},
		Upstream: oas.Upstream{
			URL: "http://upstream.url",
		},
		Middleware: &oas.Middleware{
			McpTools: map[string]*oas.MCPPrimitive{
				"test-tool": {
					Operation: oas.Operation{
						Allow: &oas.Allowance{
							Enabled: true,
						},
					},
				},
			},
		},
	}

	validOASObject := newMCPValidatorTestOAS(&validXTykAPIGateway)
	validMCP3Definition, err := validOASObject.MarshalJSON()
	if err != nil {
		t.Fatalf("failed to marshal valid OAS object: %v", err)
	}

	t.Run("valid MCP object", func(t *testing.T) {
		t.Parallel()
		err := ValidateMCPObject(validMCP3Definition, "3.0.3")
		assert.Nil(t, err)
	})

	t.Run("valid MCP object with resources", func(t *testing.T) {
		t.Parallel()
		extWithResources := validXTykAPIGateway
		extWithResources.Middleware = &oas.Middleware{
			McpResources: map[string]*oas.MCPPrimitive{
				"test-resource": {
					Operation: oas.Operation{
						Allow: &oas.Allowance{
							Enabled: true,
						},
					},
				},
			},
		}
		mcpWithResources := newMCPValidatorTestOAS(&extWithResources)
		definition, err := mcpWithResources.MarshalJSON()
		if err != nil {
			t.Fatalf("failed to marshal MCP with resources: %v", err)
		}

		err = ValidateMCPObject(definition, "3.0.3")
		assert.Nil(t, err)
	})

	t.Run("valid MCP object with prompts", func(t *testing.T) {
		t.Parallel()
		extWithPrompts := validXTykAPIGateway
		extWithPrompts.Middleware = &oas.Middleware{
			McpPrompts: map[string]*oas.MCPPrimitive{
				"test-prompt": {
					Operation: oas.Operation{
						Allow: &oas.Allowance{
							Enabled: true,
						},
					},
				},
			},
		}
		mcpWithPrompts := newMCPValidatorTestOAS(&extWithPrompts)
		definition, err := mcpWithPrompts.MarshalJSON()
		if err != nil {
			t.Fatalf("failed to marshal MCP with prompts: %v", err)
		}

		err = ValidateMCPObject(definition, "3.0.3")
		assert.Nil(t, err)
	})

	t.Run("valid MCP object with all MCP fields", func(t *testing.T) {
		t.Parallel()
		extWithAll := validXTykAPIGateway
		extWithAll.Middleware = &oas.Middleware{
			McpTools: map[string]*oas.MCPPrimitive{
				"tool1": {
					Operation: oas.Operation{
						Allow: &oas.Allowance{Enabled: true},
					},
				},
			},
			McpResources: map[string]*oas.MCPPrimitive{
				"resource1": {
					Operation: oas.Operation{
						Allow: &oas.Allowance{Enabled: true},
					},
				},
			},
			McpPrompts: map[string]*oas.MCPPrimitive{
				"prompt1": {
					Operation: oas.Operation{
						Allow: &oas.Allowance{Enabled: true},
					},
				},
			},
		}
		mcpWithAll := newMCPValidatorTestOAS(&extWithAll)
		definition, err := mcpWithAll.MarshalJSON()
		if err != nil {
			t.Fatalf("failed to marshal MCP with all fields: %v", err)
		}

		err = ValidateMCPObject(definition, "3.0.3")
		assert.Nil(t, err)
	})

	invalidXTykAPIGateway := validXTykAPIGateway
	invalidXTykAPIGateway.Info = oas.Info{} // Empty name should fail
	invalidXTykAPIGateway.Server.GatewayTags = &oas.GatewayTags{Enabled: true, Tags: []string{}}
	invalidOASObject := newMCPValidatorTestOAS(&invalidXTykAPIGateway)
	invalidMCP3Definition, err := invalidOASObject.MarshalJSON()
	if err != nil {
		t.Fatalf("failed to marshal invalid OAS object: %v", err)
	}

	t.Run("invalid MCP object", func(t *testing.T) {
		t.Parallel()
		err := ValidateMCPObject(invalidMCP3Definition, "3.0.3")
		expectedErrs := []string{
			`x-tyk-api-gateway.info.name: Does not match pattern '\S+'`,
		}
		actualErrs := strings.Split(err.Error(), "\n")
		assert.ElementsMatch(t, expectedErrs, actualErrs)
	})

	var wrongTypedMCPDefinition = []byte(`{
		"openapi": "3.0.0",
		"info": {
			"version": "1.0.0",
			"title": "MCP Test API",
			"license": {
				"name": "MIT"
			}
		},
		"servers": [
			{
				"url": "http://mcp.example.io/v1"
			}
		],
		"paths": {
			"/test": {
				"get": {
					"summary": "Test endpoint",
					"operationId": "testOp",
					"tags": "test"
				}
			}
		},
		"x-tyk-api-gateway": {
			"info": {
				"name": "mcp-test",
				"state": {
					"active": true
				}
			},
			"upstream": {
				"url": "http://upstream.url"
			},
			"server": {
				"listenPath": {
					"value": "/mcp-test"
				}
			}
		}
	}`)

	t.Run("wrong typed MCP object", func(t *testing.T) {
		t.Parallel()
		err := ValidateMCPObject(wrongTypedMCPDefinition, "3.0.3")
		expectedErr := fmt.Sprintf("%s\n%s",
			"paths./test.get: responses is required",
			"paths./test.get.tags: Invalid type. Expected: array, given: string")
		assert.Equal(t, expectedErr, err.Error())
	})

	t.Run("should error when requested mcp schema not found", func(t *testing.T) {
		t.Parallel()
		reqOASVersion := "4.0.3"
		err := ValidateMCPObject(validMCP3Definition, reqOASVersion)
		expectedErr := fmt.Errorf(mcpSchemaVersionNotFoundFmt, reqOASVersion)
		assert.Equal(t, expectedErr, err)
	})
}

func TestValidateMCPObject_3_1(t *testing.T) {
	t.Parallel()

	// Create minimal valid MCP 3.1 document
	validMCP31Doc := []byte(`{
		"openapi": "3.1.0",
		"info": {
			"title": "MCP API 3.1",
			"version": "1.0.0"
		},
		"paths": {
			"/test": {
				"get": {
					"responses": {
						"200": {
							"description": "Success"
						}
					}
				}
			}
		},
		"x-tyk-api-gateway": {
			"info": {
				"name": "mcp-api-3.1",
				"state": {
					"active": true
				}
			},
			"upstream": {
				"url": "http://localhost:8080"
			},
			"server": {
				"listenPath": {
					"value": "/mcp-api-3.1/"
				}
			},
			"middleware": {
				"mcpTools": {
					"test-tool": {
						"allow": {
							"enabled": true
						}
					}
				}
			}
		}
	}`)

	t.Run("valid MCP 3.1 document with version 3.1.0", func(t *testing.T) {
		t.Parallel()
		err := ValidateMCPObject(validMCP31Doc, "3.1.0")
		assert.NoError(t, err)
	})

	t.Run("valid MCP 3.1 document with version 3.1", func(t *testing.T) {
		t.Parallel()
		err := ValidateMCPObject(validMCP31Doc, "3.1")
		assert.NoError(t, err)
	})
}

func Test_loadMCPSchema(t *testing.T) {
	t.Parallel()
	t.Run("load MCP schemas", func(t *testing.T) {
		t.Parallel()
		err := loadMCPSchema()
		assert.Nil(t, err)
		assert.NotNil(t, mcpJSONSchemas)

		// Verify we have at least 3.0 and 3.1 schemas
		assert.Contains(t, mcpJSONSchemas, "3.0", "Should load MCP 3.0 schema")
		assert.Contains(t, mcpJSONSchemas, "3.1", "Should load MCP 3.1 schema")

		for mcpVersion, schemaData := range mcpJSONSchemas {
			// Check x-tyk-api-gateway extension is in properties
			var xTykAPIGateway []byte
			xTykAPIGateway, _, _, err = jsonparser.Get(schemaData, keyProperties, ExtensionTykAPIGateway)
			assert.NoError(t, err, "x-tyk-api-gateway should exist in properties for version %s", mcpVersion)
			assert.NotNil(t, xTykAPIGateway, "x-tyk-api-gateway should not be nil for version %s", mcpVersion)

			// Detect which definitions key this version uses
			defsKey := GetDefinitionsKey(schemaData)

			// Check X-Tyk-Server is in the correct definitions location
			var xTykServer []byte
			xTykServer, _, _, err = jsonparser.Get(schemaData, defsKey, "X-Tyk-Server")
			assert.NoError(t, err, "X-Tyk-Server should exist in %s for version %s", defsKey, mcpVersion)
			assert.NotNil(t, xTykServer, "X-Tyk-Server should not be nil for version %s", mcpVersion)

			// Verify the correct key is used based on version
			if strings.HasPrefix(mcpVersion, "3.0") {
				assert.Equal(t, "definitions", defsKey, "MCP 3.0 should use 'definitions'")
			} else if strings.HasPrefix(mcpVersion, "3.1") {
				assert.Equal(t, "$defs", defsKey, "MCP 3.1 should use '$defs'")
			}
		}
	})
}

func TestGetDefinitionsKey(t *testing.T) {
	t.Parallel()

	t.Run("returns $defs for MCP 3.1 schema", func(t *testing.T) {
		t.Parallel()
		schema31 := []byte(`{"$defs": {}, "properties": {}}`)
		key := GetDefinitionsKey(schema31)
		assert.Equal(t, "$defs", key)
	})

	t.Run("returns definitions for MCP 3.0 schema", func(t *testing.T) {
		t.Parallel()
		schema30 := []byte(`{"definitions": {}, "properties": {}}`)
		key := GetDefinitionsKey(schema30)
		assert.Equal(t, "definitions", key)
	})

	t.Run("falls back to definitions when neither key exists", func(t *testing.T) {
		t.Parallel()
		schemaUnknown := []byte(`{"properties": {}}`)
		key := GetDefinitionsKey(schemaUnknown)
		assert.Equal(t, "definitions", key)
	})

	t.Run("prefers $defs when both keys exist", func(t *testing.T) {
		t.Parallel()
		schemaBoth := []byte(`{"$defs": {}, "definitions": {}, "properties": {}}`)
		key := GetDefinitionsKey(schemaBoth)
		assert.Equal(t, "$defs", key)
	})
}

func Test_findDefaultVersion(t *testing.T) {
	t.Parallel()
	t.Run("single version", func(t *testing.T) {
		rawVersions := []string{"3.0"}

		assert.Equal(t, "3.0", findDefaultVersion(rawVersions))
	})

	t.Run("multiple versions", func(t *testing.T) {
		rawVersions := []string{"3.0", "2.0", "3.1.0"}

		assert.Equal(t, "3.1", findDefaultVersion(rawVersions))
	})
}

func Test_setDefaultVersion(t *testing.T) {
	err := loadMCPSchema()
	assert.NoError(t, err)

	setDefaultVersion()
	assert.Equal(t, "3.0", defaultVersion)
}

func TestGetMCPSchema(t *testing.T) {
	err := loadMCPSchema()
	assert.NoError(t, err)

	t.Run("return default version when req version is empty", func(t *testing.T) {
		schema, err := GetMCPSchema("")
		assert.NoError(t, err)
		assert.NotEmpty(t, schema)
		assert.NotEmpty(t, mcpJSONSchemas["3.0"])
	})

	t.Run("return minor version schema when req version is including patch version", func(t *testing.T) {
		schema, err := GetMCPSchema("3.0.8")
		assert.NoError(t, err)
		assert.NotEmpty(t, schema)
		assert.NotEmpty(t, mcpJSONSchemas["3.0"])
	})

	t.Run("return minor version 0 when only major version is requested", func(t *testing.T) {
		schema, err := GetMCPSchema("3")
		assert.NoError(t, err)
		assert.NotEmpty(t, schema)
		assert.NotEmpty(t, mcpJSONSchemas["3.0"])
	})

	t.Run("return error when non existing mcp schema is requested", func(t *testing.T) {
		reqOASVersion := "4.0.3"
		_, err = GetMCPSchema(reqOASVersion)
		expectedErr := fmt.Errorf(mcpSchemaVersionNotFoundFmt, reqOASVersion)
		assert.Equal(t, expectedErr, err)
	})

	t.Run("return error when requested version is not of semver", func(t *testing.T) {
		reqOASVersion := "a.0.3"
		_, err = GetMCPSchema(reqOASVersion)
		expectedErr := fmt.Errorf("malformed version: %s", reqOASVersion)
		assert.Equal(t, expectedErr, err)
	})

	t.Run("return 3.1 schema when version 3.1 is requested", func(t *testing.T) {
		schema, err := GetMCPSchema("3.1")
		assert.NoError(t, err)
		assert.NotEmpty(t, schema)

		// Verify it's the 3.1 schema by checking it uses $defs
		defsKey := GetDefinitionsKey(schema)
		assert.Equal(t, "$defs", defsKey, "MCP 3.1 schema should use $defs")
	})

	t.Run("return 3.1 schema when version 3.1.0 is requested", func(t *testing.T) {
		schema, err := GetMCPSchema("3.1.0")
		assert.NoError(t, err)
		assert.NotEmpty(t, schema)

		// Verify it's the 3.1 schema
		defsKey := GetDefinitionsKey(schema)
		assert.Equal(t, "$defs", defsKey)
	})
}

func TestValidateMCPObject_WithPRM(t *testing.T) {
	t.Parallel()

	t.Run("valid MCP object with PRM configuration", func(t *testing.T) {
		t.Parallel()

		mcpWithPRM := oas.OAS{
			T: openapi3.T{
				OpenAPI: "3.0.3",
				Info:    &openapi3.Info{},
				Paths:   openapi3.NewPaths(),
			},
		}

		ext := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "mcp-api-prm",
				State: oas.State{
					Active: true,
				},
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/mcp-api-prm/",
				},
				Authentication: &oas.Authentication{
					Enabled: true,
					ProtectedResourceMetadata: &oas.ProtectedResourceMetadata{
						Enabled:              true,
						Resource:             "https://api.example.com",
						AuthorizationServers: []string{"https://auth.example.com"},
						ScopesSupported:      []string{"read", "write"},
					},
				},
			},
			Upstream: oas.Upstream{
				URL: "http://upstream.url",
			},
			Middleware: &oas.Middleware{
				McpTools: map[string]*oas.MCPPrimitive{
					"test-tool": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{
								Enabled: true,
							},
						},
					},
				},
			},
		}

		mcpWithPRM.SetTykExtension(&ext)
		definition, err := mcpWithPRM.MarshalJSON()
		if err != nil {
			t.Fatalf("failed to marshal MCP with PRM: %v", err)
		}

		err = ValidateMCPObject(definition, "3.0.3")
		assert.NoError(t, err)
	})
}

func TestValidateMCPObject_RestrictedMiddleware(t *testing.T) {
	t.Parallel()

	buildMCPDoc := func(toolMiddleware string) []byte {
		return []byte(`{
			"openapi": "3.0.3",
			"info": {"title": "MCP Test", "version": "1.0.0"},
			"paths": {
				"/test": {
					"post": {
						"responses": {"200": {"description": "OK"}}
					}
				}
			},
			"x-tyk-api-gateway": {
				"info": {
					"name": "mcp-test",
					"state": {"active": true}
				},
				"upstream": {"url": "http://upstream.url"},
				"server": {
					"listenPath": {"value": "/mcp-test"}
				},
				"middleware": {
					"mcpTools": {
						"test-tool": ` + toolMiddleware + `
					}
				}
			}
		}`)
	}

	t.Run("allowed fields pass validation", func(t *testing.T) {
		t.Parallel()
		doc := buildMCPDoc(`{
			"allow": {"enabled": true},
			"rateLimit": {"enabled": true, "rate": 100, "per": "1m"},
			"requestSizeLimit": {"enabled": true, "value": 1024}
		}`)
		err := ValidateMCPObject(doc, "3.0.3")
		assert.NoError(t, err)
	})

	// Restricted middleware fields are accepted by schema (permissive validation for forward compatibility).
	// Enforcement happens at extraction layer (see TestMCPPrimitive_DisabledMiddleware).
	restrictedFields := []struct {
		name       string
		middleware string
	}{
		{
			name:       "urlRewrite accepted by schema (ignored at extraction)",
			middleware: `{"urlRewrite": {"enabled": true, "pattern": ".*", "rewriteTo": "/new"}}`,
		},
		{
			name:       "transformRequestMethod accepted by schema (ignored at extraction)",
			middleware: `{"transformRequestMethod": {"enabled": true, "toMethod": "GET"}}`,
		},
		{
			name:       "transformResponseBody accepted by schema (ignored at extraction)",
			middleware: `{"transformResponseBody": {"enabled": true, "format": "json", "body": "test"}}`,
		},
		{
			name:       "internal accepted by schema (ignored at extraction)",
			middleware: `{"internal": {"enabled": true}}`,
		},
		{
			name:       "cache accepted by schema (ignored at extraction)",
			middleware: `{"cache": {"enabled": true}}`,
		},
		{
			name:       "validateRequest accepted by schema (ignored at extraction)",
			middleware: `{"validateRequest": {"enabled": true}}`,
		},
		{
			name:       "mockResponse accepted by schema (ignored at extraction)",
			middleware: `{"mockResponse": {"enabled": true}}`,
		},
	}

	for _, tc := range restrictedFields {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := buildMCPDoc(tc.middleware)
			err := ValidateMCPObject(doc, "3.0.3")
			assert.NoError(t, err, "Schema should accept %s for forward compatibility", tc.name)
		})
	}
}

func TestValidateMCPObject_WithTykMCPServerExtension(t *testing.T) {
	t.Parallel()

	validDoc := []byte(`{
		"openapi": "3.0.3",
		"info": {"title": "MCP Proxy", "version": "1.0.0"},
		"paths": {},
		"x-tyk-api-gateway": {
			"info": {
				"name": "mcp-proxy",
				"state": {"active": true}
			},
			"upstream": {"url": "tyk://rest-1/mcp"},
			"server": {
				"listenPath": {"value": "/mcp-proxy"}
			}
		},
		"x-tyk-mcp-server": {
			"primitives": [{
				"source": {"operationId": "createOrder"},
				"name": "createOrder",
				"allow": true,
				"description": "Create an order",
				"annotations": {
					"title": "Create order",
					"readOnlyHint": false,
					"destructiveHint": true,
					"idempotentHint": false,
					"openWorldHint": true
				},
				"parameters": [{
					"param": "customer_id",
					"name": "customerId",
					"description": "Customer identifier"
				}]
			}]
		}
	}`)

	assert.NoError(t, ValidateMCPObject(validDoc, "3.0.3"))

	invalidDoc := []byte(`{
		"openapi": "3.0.3",
		"info": {"title": "MCP Proxy", "version": "1.0.0"},
		"paths": {},
		"x-tyk-api-gateway": {
			"info": {
				"name": "mcp-proxy",
				"state": {"active": true}
			},
			"upstream": {"url": "tyk://rest-1/mcp"},
			"server": {
				"listenPath": {"value": "/mcp-proxy"}
			}
		},
		"x-tyk-mcp-server": {
			"primitives": [{
				"source": {"operationId": "createOrder"},
				"name": "createOrder",
				"allow": "yes"
			}]
		}
	}`)

	err := ValidateMCPObject(invalidDoc, "3.0.3")
	assert.Error(t, err)
	if err != nil {
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.allow")
	}

	invalidAnnotationDoc := []byte(`{
		"openapi": "3.0.3",
		"info": {"title": "MCP Proxy", "version": "1.0.0"},
		"paths": {},
		"x-tyk-api-gateway": {
			"info": {
				"name": "mcp-proxy",
				"state": {"active": true}
			},
			"upstream": {"url": "tyk://rest-1/mcp"},
			"server": {
				"listenPath": {"value": "/mcp-proxy"}
			}
		},
		"x-tyk-mcp-server": {
			"primitives": [{
				"source": {"operationId": "createOrder"},
				"name": "createOrder",
				"annotations": {
					"title": "Create order",
					"unknownHint": true
				}
			}]
		}
	}`)

	err = ValidateMCPObject(invalidAnnotationDoc, "3.0.3")
	assert.Error(t, err)
	if err != nil {
		assert.Contains(t, err.Error(), "annotations")
		assert.Contains(t, err.Error(), "unknownHint")
	}
}

func TestValidateMCPObject_WithTykMCPServerExtensionToolNameLength(t *testing.T) {
	t.Parallel()

	docWithName := func(toolName string, paramName string) []byte {
		return []byte(fmt.Sprintf(`{
			"openapi": "3.0.3",
			"info": {"title": "MCP Proxy", "version": "1.0.0"},
			"paths": {},
			"x-tyk-api-gateway": {
				"info": {
					"name": "mcp-proxy",
					"state": {"active": true}
				},
				"upstream": {"url": "tyk://rest-1/mcp"},
				"server": {
					"listenPath": {"value": "/mcp-proxy"}
				}
			},
			"x-tyk-mcp-server": {
				"primitives": [{
					"source": {"operationId": "createOrder"},
					"name": %q,
					"parameters": [{
						"param": "customer_id",
						"name": %q
					}]
				}]
			}
		}`, toolName, paramName))
	}

	validName := strings.Repeat("a", 128)
	assert.NoError(t, ValidateMCPObject(docWithName(validName, validName), "3.0.3"))

	invalidName := strings.Repeat("a", 129)
	err := ValidateMCPObject(docWithName(invalidName, validName), "3.0.3")
	assert.Error(t, err)
	if err != nil {
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.name")
	}

	err = ValidateMCPObject(docWithName(validName, invalidName), "3.0.3")
	assert.Error(t, err)
	if err != nil {
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.parameters.0.name")
	}
}

func TestGetMCPSchema_ContainsMCPExtensions(t *testing.T) {
	t.Parallel()

	err := loadMCPSchema()
	assert.NoError(t, err)

	t.Run("MCP schema contains x-tyk-api-gateway extension", func(t *testing.T) {
		t.Parallel()
		schema, err := GetMCPSchema("3.0")
		assert.NoError(t, err)

		// Verify x-tyk-api-gateway property exists
		_, _, _, err = jsonparser.Get(schema, keyProperties, ExtensionTykAPIGateway)
		assert.NoError(t, err, "x-tyk-api-gateway should be present in MCP schema")
	})

	t.Run("MCP schema contains x-tyk-mcp-server extension", func(t *testing.T) {
		t.Parallel()
		schema, err := GetMCPSchema("3.0")
		assert.NoError(t, err)

		_, _, _, err = jsonparser.Get(schema, keyProperties, ExtensionTykMCPServer)
		assert.NoError(t, err, "x-tyk-mcp-server should be present in MCP schema")
	})
}

func TestValidateMCPObject_RemoteToolOverrides(t *testing.T) {
	t.Parallel()

	doc := func(primitive string) []byte {
		return []byte(`{
			"openapi": "3.0.3",
			"info": {"title": "GitHub MCP", "version": "1.0.0"},
			"paths": {},
			"x-tyk-api-gateway": {
				"info": {"name": "github", "state": {"active": true}},
				"upstream": {"url": "https://mcp.example.com/mcp"},
				"server": {"listenPath": {"value": "/github/"}}
			},
			"x-tyk-mcp-server": {"primitives": [` + primitive + `]}
		}`)
	}

	t.Run("toolName selector with annotations accepted", func(t *testing.T) {
		assert.NoError(t, ValidateMCPObject(doc(`{
			"source": {"toolName": "create_issue"},
			"name": "open_issue",
			"description": "Open an issue",
			"annotations": {"title": "Create GitHub issue", "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true}
		}`), "3.0.3"))
	})

	t.Run("non-boolean hint names the field", func(t *testing.T) {
		err := ValidateMCPObject(doc(`{"source": {"toolName": "delete_repo"}, "annotations": {"destructiveHint": "yes"}}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.annotations.destructiveHint")
		assert.Contains(t, err.Error(), "Expected: boolean")
	})

	t.Run("toolName combined with operationId rejected", func(t *testing.T) {
		err := ValidateMCPObject(doc(`{"source": {"toolName": "delete_repo", "operationId": "deleteRepo"}}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.source")
	})

	t.Run("toolName combined with path and method rejected", func(t *testing.T) {
		err := ValidateMCPObject(doc(`{"source": {"toolName": "delete_repo", "path": "/repos", "method": "DELETE"}}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.source")
	})

	t.Run("empty toolName rejected", func(t *testing.T) {
		err := ValidateMCPObject(doc(`{"source": {"toolName": ""}}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.source.toolName")
	})

	t.Run("toolName with whitespace or invalid characters rejected", func(t *testing.T) {
		for _, toolName := range []string{" delete_repo", "delete repo", strings.Repeat("a", 129)} {
			err := ValidateMCPObject(doc(`{"source": {"toolName": "`+toolName+`"}}`), "3.0.3")
			require.Error(t, err, toolName)
			assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.source.toolName", toolName)
		}
	})

	t.Run("name over 128 characters states the limit", func(t *testing.T) {
		err := ValidateMCPObject(doc(`{"source": {"toolName": "delete_repo"}, "name": "`+strings.Repeat("a", 129)+`"}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "x-tyk-mcp-server.primitives.0.name")
		assert.Contains(t, err.Error(), "128")
	})
}

func TestValidateMCPObject_WithTykMCPAggregatorExtension(t *testing.T) {
	t.Parallel()

	doc := func(aggregator string) []byte {
		return []byte(`{
			"openapi": "3.0.3",
			"info": {"title": "company-tools", "version": "1.0.0"},
			"paths": {},
			"x-tyk-api-gateway": {
				"info": {"name": "company-tools", "state": {"active": true}},
				"upstream": {"url": "tyk://mcp-aggregator"},
				"server": {"listenPath": {"value": "/company-tools/"}}
			},
			"x-tyk-mcp-aggregator": ` + aggregator + `
		}`)
	}

	t.Run("schema contains the extension", func(t *testing.T) {
		t.Parallel()
		schema, err := GetMCPSchema("3.0")
		require.NoError(t, err)
		_, _, _, err = jsonparser.Get(schema, keyProperties, ExtensionTykMCPAggregator)
		assert.NoError(t, err)
	})

	t.Run("accepts upstreams with and without tools", func(t *testing.T) {
		t.Parallel()
		assert.NoError(t, ValidateMCPObject(doc(`{"upstreams":[
			{"apiId":"orders-mcp","alias":"orders","tools":["list_orders"]},
			{"apiId":"github-mcp","alias":"github"}
		]}`), "3.0.3"))
	})

	t.Run("requires apiId and alias", func(t *testing.T) {
		t.Parallel()
		err := ValidateMCPObject(doc(`{"upstreams":[{"alias":"orders"}]}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "apiId")

		err = ValidateMCPObject(doc(`{"upstreams":[{"apiId":"orders-mcp"}]}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "alias")
	})

	t.Run("rejects unknown fields and wrong tool types", func(t *testing.T) {
		t.Parallel()
		err := ValidateMCPObject(doc(`{"upstreams":[{"apiId":"orders-mcp","alias":"orders","enabled":true}]}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "enabled")

		err = ValidateMCPObject(doc(`{"upstreams":[{"apiId":"orders-mcp","alias":"orders","tools":[1]}]}`), "3.0.3")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "x-tyk-mcp-aggregator.upstreams.0.tools.0")
	})
}

func TestValidateMCPObject_LimitsMCPAggregatorUpstreams(t *testing.T) {
	t.Parallel()

	upstreams := make([]string, 51)
	for i := range upstreams {
		upstreams[i] = fmt.Sprintf(`{"apiId":"mcp-%d","alias":"a%d"}`, i, i)
	}
	doc := []byte(`{
		"openapi": "3.0.3",
		"info": {"title": "company-tools", "version": "1.0.0"},
		"paths": {},
		"x-tyk-api-gateway": {
			"info": {"name": "company-tools", "state": {"active": true}},
			"upstream": {"url": "tyk://mcp-aggregator"},
			"server": {"listenPath": {"value": "/company-tools/"}}
		},
		"x-tyk-mcp-aggregator": {"upstreams": [` + strings.Join(upstreams, ",") + `]}
	}`)

	err := ValidateMCPObject(doc, "3.0.3")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "x-tyk-mcp-aggregator.upstreams")

	assert.NoError(t, ValidateMCPObject(bytes.Replace(doc, []byte(`,{"apiId":"mcp-50","alias":"a50"}`), nil, 1), "3.0.3"))
}
