# API Reference - OpenAPI Security Scanner

## Base URL

```
http://localhost:5000/api
```

## Endpoints

### Health Check

**GET** `/health`

Check if the API is running.

**Response:**
```json
{
  "status": "healthy",
  "service": "OpenAPI Security Scanner",
  "version": "1.0.0"
}
```

**Status Code:** 200

---

### Scan Specification

**POST** `/scan`

Scan an OpenAPI specification for security vulnerabilities.

**Request Body:**
```json
{
  "spec_input": "string (JSON/YAML or URL)"
}
```

**Parameters:**
- `spec_input` (required): Raw OpenAPI spec (JSON/YAML format) or a URL to fetch from

**Examples:**

1. **Inline JSON:**
```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "spec_input": "{\"openapi\": \"3.0.0\", \"info\": {\"title\": \"Test\", \"version\": \"1.0\"}, \"paths\": {}}"
  }'
```

2. **Inline YAML:**
```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "spec_input": "openapi: 3.0.0\ninfo:\n  title: Test\n  version: 1.0\npaths: {}"
  }'
```

3. **From URL:**
```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "spec_input": "https://api.example.com/openapi.json"
  }'
```

**Response:**
```json
{
  "success": true,
  "spec_summary": {
    "title": "User Management API",
    "version": "1.0.0",
    "description": "API for managing users",
    "openapi_version": "3.0.0",
    "total_endpoints": 5,
    "method_breakdown": {
      "GET": 2,
      "POST": 1,
      "PUT": 1,
      "DELETE": 1
    },
    "total_paths": 3,
    "has_security_schemes": true,
    "security_schemes": ["oauth2", "apiKey"],
    "servers": ["https://api.example.com/v1"]
  },
  "spec_format": "yaml",
  "validation": {
    "is_valid": true,
    "errors": [],
    "warnings": []
  },
  "security_scan": {
    "issues": [
      {
        "rule_id": "EXPOSURE_001",
        "severity": "HIGH",
        "title": "Sensitive Data Exposure",
        "description": "Potential sensitive data in response",
        "path": "$.paths./users.get.responses",
        "recommendation": "Review if this field is necessary in response",
        "affected_endpoints": ["GET /users"]
      }
    ],
    "statistics": {
      "total": 1,
      "critical": 0,
      "high": 1,
      "medium": 0,
      "low": 0,
      "info": 0
    }
  },
  "parse_warnings": []
}
```

**Status Codes:**
- `200` - Scan completed successfully
- `400` - Invalid request (missing or malformed spec)
- `500` - Server error

---

### Validate Specification

**POST** `/validate`

Validate an OpenAPI specification without security scan.

**Request Body:**
```json
{
  "spec_input": "string (JSON/YAML or URL)"
}
```

**Response:**
```json
{
  "success": true,
  "is_valid": true,
  "spec_summary": { ... },
  "spec_format": "yaml",
  "errors": [],
  "warnings": [
    "API description is missing (helpful for documentation)"
  ],
  "parse_warnings": []
}
```

**Status Codes:**
- `200` - Validation completed
- `400` - Invalid spec format
- `500` - Server error

---

### Get Security Rules

**GET** `/rules`

Retrieve all available security rules and their metadata.

**Response:**
```json
{
  "rules": {
    "AUTH_001": {
      "title": "Missing Authentication",
      "description": "API endpoint does not define authentication mechanism",
      "severity": "CRITICAL",
      "category": "OWASP API1"
    },
    "AUTH_002": {
      "title": "Weak API Key Security",
      "description": "API uses basic auth or unencrypted API keys without HTTPS enforcement",
      "severity": "HIGH",
      "category": "OWASP API1"
    },
    "BOLA_001": {
      "title": "Broken Object Level Authorization",
      "description": "Endpoint parameters allow direct object reference without validation",
      "severity": "CRITICAL",
      "category": "OWASP API2"
    }
    // ... more rules
  },
  "total_rules": 17
}
```

**Status Codes:**
- `200` - Success

---

### Scan MCP Server Configuration

**POST** `/scan/mcp` ⭐ NEW

Scan a Model Context Protocol (MCP) server configuration for security vulnerabilities.

**Request Body:**
```json
{
  "mcp_config": {
    "name": "string",
    "authentication": {...},
    "resources": [...],
    "tools": [...],
    "monitoring": {...},
    "environment": {...}
  }
}
```

**Parameters:**
- `mcp_config` (required): MCP server configuration object

**Example:**
```bash
curl -X POST http://localhost:5000/api/scan/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "mcp_config": {
      "name": "Knowledge Base MCP",
      "authentication": {"type": "mTLS"},
      "resources": [
        {"name": "documents", "access_control": {"required": true}}
      ],
      "tools": [
        {"name": "search", "requires_confirmation": false}
      ],
      "environment": {
        "DATABASE_PASSWORD": "${AWS_SECRETSMANAGER:db-pass}"
      }
    }
  }'
```

**Response:**
```json
{
  "success": true,
  "scan_type": "mcp",
  "security_scan": {
    "issues": [
      {
        "rule_id": "MCP_AUTH_001",
        "severity": "CRITICAL",
        "title": "Missing Authentication",
        "description": "No authentication mechanism configured",
        "affected_component": "authentication",
        "recommendation": "Enable mTLS or OAuth2 authentication"
      }
    ],
    "statistics": {
      "total": 1,
      "critical": 1,
      "high": 0,
      "medium": 0,
      "low": 0,
      "info": 0
    }
  }
}
```

**MCP Rules Checked:**
- MCP_AUTH_001: Missing Authentication
- MCP_AUTH_002: Weak Authentication
- MCP_RESOURCE_001: Unrestricted Resource Access
- MCP_RESOURCE_002: Missing Rate Limiting
- MCP_TOOL_001: Dangerous Tool Operations
- MCP_PROM_001: Prometheus Endpoint Exposed
- MCP_SAMPLING_001: Log Sampling Data Filtering
- MCP_ENV_001: Sensitive Environment Variables

**Status Codes:**
- `200` - Success
- `400` - Missing or invalid mcp_config
- `500` - Server error

---

### Scan with LLM Analysis

**POST** `/scan/with-llm` ⭐ NEW

Scan an OpenAPI specification and enhance results with Claude AI-powered analysis.

**Requirements:**
- Set `ANTHROPIC_API_KEY` environment variable

**Request Body:**
```json
{
  "spec_input": "string (JSON/YAML or URL)"
}
```

**Parameters:**
- `spec_input` (required): Raw OpenAPI spec (JSON/YAML format) or a URL

**Example:**
```bash
export ANTHROPIC_API_KEY="sk-ant-..."

curl -X POST http://localhost:5000/api/scan/with-llm \
  -H "Content-Type: application/json" \
  -d '{
    "spec_input": "openapi: 3.0.0\ninfo:\n  title: My API\n  version: 1.0\npaths:\n  /users:\n    get:\n      summary: List users"
  }'
```

**Response:**
```json
{
  "success": true,
  "results": {
    "spec_summary": {
      "title": "My API",
      "version": "1.0",
      "total_endpoints": 1,
      "openapi_version": "3.0.0"
    },
    "validation": {
      "is_valid": true,
      "errors": []
    },
    "security_scan": {
      "issues": [
        {
          "rule_id": "AUTH_001",
          "severity": "CRITICAL",
          "title": "Missing Authentication",
          "description": "No security schemes defined"
        }
      ]
    },
    "llm_analysis": {
      "issues_explained": [
        {
          "rule_id": "AUTH_001",
          "title": "Missing Authentication",
          "explanation": "Your API currently has no way to verify who is making requests. An attacker could write an automated script to download all data without any authentication. Business impact: GDPR fines up to €20 million, customer trust damage, lawsuits.",
          "fix": "STEP 1: Add OAuth2 to your OpenAPI spec\ncomponents:\n  securitySchemes:\n    oauth2:\n      type: oauth2\n      flows:\n        authorizationCode:\n          authorizationUrl: https://auth.example.com/authorize\n          tokenUrl: https://auth.example.com/token\n\nSTEP 2: Apply security to all endpoints\npaths:\n  /users:\n    get:\n      security:\n        - oauth2: [read:users]"
        }
      ],
      "summary": "Your API has 1 CRITICAL issue requiring immediate attention. Authentication must be added before production deployment. Estimated fix time: 2-4 hours."
    }
  }
}
```

**LLM Features:**
- Plain-English vulnerability explanations
- Step-by-step remediation with code examples
- Business impact assessment
- Executive summaries
- Technology stack-specific recommendations

**Cost Note:**
- Free Claude tier: 5 credits/month (sufficient for testing)
- Typical scan cost: $0.003-0.01 per issue
- Analyzer limits to top 3 issues for cost management

**Status Codes:**
- `200` - Success
- `400` - Missing spec_input or invalid spec
- `500` - Server error or API key not set

---

## Response Objects

### SecurityIssue

```json
{
  "rule_id": "AUTH_001",
  "severity": "CRITICAL",
  "title": "Missing Authentication",
  "description": "No authentication mechanism defined globally",
  "path": "$.security | $.components.securitySchemes",
  "recommendation": "Define security schemes (OAuth 2.0, API Key, or OpenID Connect)",
  "affected_endpoints": ["GET /users", "POST /users"]
}
```

**Fields:**
- `rule_id`: Unique identifier for the rule
- `severity`: One of [CRITICAL, HIGH, MEDIUM, LOW, INFO]
- `title`: Short title of the issue
- `description`: Detailed explanation
- `path`: JSON path to the problematic element in the spec
- `recommendation`: How to fix the issue
- `affected_endpoints`: List of endpoints affected

### SpecSummary

```json
{
  "title": "API Title",
  "version": "1.0.0",
  "description": "API description",
  "openapi_version": "3.0.0",
  "total_endpoints": 5,
  "method_breakdown": {
    "GET": 2,
    "POST": 2,
    "DELETE": 1
  },
  "total_paths": 3,
  "has_security_schemes": true,
  "security_schemes": ["oauth2"],
  "servers": ["https://api.example.com/v1"]
}
```

### ScanStatistics

```json
{
  "total": 10,
  "critical": 2,
  "high": 4,
  "medium": 3,
  "low": 1,
  "info": 0
}
```

---

## Error Responses

### 400 Bad Request

```json
{
  "success": false,
  "error": "Missing spec_input or spec_url",
  "message": "Provide either raw spec (JSON/YAML) or a URL"
}
```

### 404 Not Found

```json
{
  "error": "Endpoint not found",
  "message": "Check API documentation"
}
```

### 500 Internal Server Error

```json
{
  "success": false,
  "error": "Internal server error: [error message]"
}
```

---

## Python Integration Example

```python
import requests
import json

# Scan an API specification
url = "http://localhost:5000/api/scan"

spec = {
    "openapi": "3.0.0",
    "info": {"title": "Test API", "version": "1.0"},
    "paths": {}
}

payload = {
    "spec_input": json.dumps(spec)
}

response = requests.post(url, json=payload)
result = response.json()

# Access results
if result['success']:
    stats = result['security_scan']['statistics']
    print(f"Found {stats['total']} issues:")
    print(f"  Critical: {stats['critical']}")
    print(f"  High: {stats['high']}")
    
    for issue in result['security_scan']['issues']:
        print(f"  - [{issue['severity']}] {issue['title']}")
```

---

## JavaScript Integration Example

```javascript
// Scan using JavaScript/Node.js
const spec = {
  openapi: "3.0.0",
  info: { title: "Test API", version: "1.0" },
  paths: {}
};

fetch('http://localhost:5000/api/scan', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ spec_input: JSON.stringify(spec) })
})
  .then(res => res.json())
  .then(data => {
    const stats = data.security_scan.statistics;
    console.log(`Found ${stats.total} issues`);
    data.security_scan.issues.forEach(issue => {
      console.log(`[${issue.severity}] ${issue.title}`);
    });
  });
```

---

## Rate Limiting

Currently no rate limiting implemented. Future versions will include:
- 100 requests per minute for public endpoints
- 1000 requests per minute for authenticated users

---

## Versioning

**Current API Version:** 1.0.0

The API follows semantic versioning. Breaking changes will increment the major version.

---

## Support

For issues or questions, please create an issue on GitHub or contact support.
