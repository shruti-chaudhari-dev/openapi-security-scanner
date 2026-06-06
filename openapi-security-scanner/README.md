# OpenAPI Security Scanner

## Overview

**OpenAPI Security Scanner** is a comprehensive tool that helps developers and security engineers:

1. **Generate/Validate OpenAPI Specifications** - Ensure specs follow OpenAPI standards
2. **Scan for Security Issues** - Detect vulnerabilities aligned with OWASP API Top 10
3. **Get Actionable Recommendations** - Clear remediation steps for each finding
4. **Scan MCP Servers** - Security analysis for Model Context Protocol servers ⭐ NEW
5. **AI-Powered Insights** - Claude AI provides intelligent explanations and fixes ⭐ NEW

## Features

### ✅ Core Capabilities

- **Static Security Analysis** - Scan OpenAPI specs for 17+ security rules
- **OWASP API Top 10 Coverage** - Detects all major API vulnerabilities
- **MCP Server Scanning** - Detects MCP-specific security issues (NEW)
- **LLM-Powered Analysis** - Claude AI provides explanations and fixes (NEW)
- **Multiple Input Formats** - Supports JSON, YAML, and URLs
- **REST API** - Integrate scanning into CI/CD pipelines
- **CLI Tool** - Quick command-line scanning
- **Comprehensive Reporting** - JSON and text report formats
- **Executive Summaries** - Business-focused findings and priorities

### 🔒 Security Checks Included

1. **Authentication & Authorization** (OWASP API1, API2)
   - Missing authentication mechanisms
   - Weak API key security
   - Broken Object Level Authorization (BOLA)
   - Missing authorization validation

2. **Input Validation** (OWASP API3)
   - Missing request schema validation
   - Insufficient type checking
   - SQL injection risks
   - XXE/XML injection vulnerabilities

3. **Data Exposure** (OWASP API4)
   - Sensitive data in responses
   - Missing HTTPS enforcement
   - Unencrypted sensitive information

4. **Additional Checks**
   - Rate limiting documentation
   - Insufficient logging/monitoring
   - Mass assignment vulnerabilities
   - CORS misconfiguration
   - API versioning
   - Error handling documentation

### 🤖 Advanced Features (Market Trending)

#### MCP Server Scanning ⭐
- **8 MCP-Specific Rules** - Detects vulnerabilities unique to Model Context Protocol servers
- **Real-time Protocol Analysis** - Validates authentication, resource access, and monitoring
- **Tool Safety Checks** - Ensures dangerous operations are properly protected
- **Configuration Security** - Validates secrets management and environment variables

Example:
```bash
# Scan MCP server configuration
curl -X POST http://localhost:5000/api/scan/mcp \
  -H "Content-Type: application/json" \
  -d '{"mcp_config": {...}}'

# Returns: Authentication gaps, resource restrictions, tool safeguards, secrets exposure
```

#### Claude AI-Powered Analysis ⭐
- **Intelligent Explanations** - Claude explains WHY vulnerabilities matter in business terms
- **Step-by-Step Fixes** - Code examples with remediation guidance tailored to your tech stack
- **Executive Summaries** - Prioritized action items for stakeholders
- **Best Practice Guidance** - Context-specific recommendations for your API type

Example:
```bash
# Get LLM-enhanced security analysis
curl -X POST http://localhost:5000/api/scan/with-llm \
  -H "Content-Type: application/json" \
  -d '{"spec_input": "openapi: 3.0.0..."}'

# Returns: Original findings + AI explanations + step-by-step fixes
```

Response preview:
```json
{
  "security_scan": {
    "issues": [
      {
        "rule_id": "AUTH_001",
        "title": "Missing Authentication",
        "explanation": "Your API has no way to verify who is making requests...",
        "fix": "1. Add OAuth2 provider\n2. Define security schemes...",
        "business_impact": "$50k+ potential fines + customer trust loss"
      }
    ]
  },
  "executive_summary": "3 critical issues need immediate remediation..."
}
```

## Quick Start

### Installation

```bash
cd backend
pip install -r requirements.txt
```

### CLI Usage

```bash
# Scan from file
python cli.py scan ../examples/vulnerable_api.yaml

# Scan from URL
python cli.py scan https://api.example.com/openapi.json

# Output as JSON
python cli.py scan ../examples/vulnerable_api.yaml --format json

# Save report
python cli.py scan ../examples/vulnerable_api.yaml --output report.txt
```

### API Server

```bash
# Start the Flask server
python app.py

# Server runs on http://localhost:5000
```

### API Endpoints

```bash
# Health check
curl http://localhost:5000/api/health

# Scan specification
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"spec_input": "openapi: 3.0.0\ninfo:\n  title: Test\n  version: 1.0\npaths: {}"}'

# Get security rules
curl http://localhost:5000/api/rules

# Scan MCP server configuration (NEW!)
curl -X POST http://localhost:5000/api/scan/mcp \
  -H "Content-Type: application/json" \
  -d '{"mcp_config": {"name": "MyMCP", "authentication": {"type": "mTLS"}, "resources": []}}'

# Scan with LLM-powered analysis (NEW!)
curl -X POST http://localhost:5000/api/scan/with-llm \
  -H "Content-Type: application/json" \
  -d '{"spec_input": "openapi: 3.0.0\ninfo:\n  title: Test\n  version: 1.0\npaths: {}"}' \
  -H "Authorization: Bearer $ANTHROPIC_API_KEY"
```

## Project Structure

```
openapi-security-scanner/
├── backend/
│   ├── app.py                 # Flask REST API
│   ├── cli.py                 # CLI tool
│   ├── config.py              # Configuration
│   ├── openapi_validator.py   # OpenAPI parsing & validation
│   ├── security_rules.py      # Security rules engine
│   ├── mcp_scanner.py         # MCP security scanner (NEW!)
│   ├── llm_analyzer.py        # LLM-powered analysis (NEW!)
│   ├── requirements.txt       # Python dependencies
│   └── __init__.py
├── docs/
│   ├── README.md              # Main documentation
│   ├── GETTING_STARTED.md     # Quick start guide
│   ├── OPENAPI_GUIDE.md       # OpenAPI generation guide
│   ├── SECURITY_RULES.md      # Security rules documentation
│   ├── API_REFERENCE.md       # REST API documentation
│   ├── MCP_SECURITY.md        # MCP security guide (NEW!)
│   ├── LLM_ANALYSIS.md        # LLM integration guide (NEW!)
│   ├── DEPLOYMENT.md          # Deployment guides
│   ├── SETUP_GITHUB.md        # GitHub setup strategy
│   └── CONTRIBUTING.md        # Contribution guidelines
├── examples/
│   ├── vulnerable_api.yaml    # Example vulnerable OpenAPI spec
│   ├── secure_api.yaml        # Example secure OpenAPI spec
│   ├── vulnerable_mcp_config.json  # Example vulnerable MCP config (NEW!)
│   └── secure_mcp_config.json      # Example secure MCP config (NEW!)
├── tests/
│   └── test_scanner.py        # Unit tests
├── docs/
│   ├── SECURITY_RULES.md      # Detailed rule documentation
│   ├── API_REFERENCE.md       # REST API documentation
│   └── OPENAPI_GUIDE.md       # OpenAPI generation guide
├── README.md                  # This file
└── .gitignore
```

## Security Rules Details

### OWASP API1: Broken Authentication

**Rule AUTH_001** - Missing Authentication
- **Severity**: CRITICAL
- **Issue**: API endpoint does not define authentication mechanism
- **Fix**: Define security schemes (OAuth 2.0, API Key, or OpenID Connect)

**Rule AUTH_002** - Weak API Key Security
- **Severity**: HIGH
- **Issue**: API uses basic auth or unencrypted API keys
- **Fix**: Use Bearer tokens or OAuth 2.0, enforce HTTPS

### OWASP API2: Broken Object Level Authorization

**Rule BOLA_001** - Resource access without authorization
- **Severity**: CRITICAL
- **Issue**: Endpoint has no authorization validation for resource IDs
- **Fix**: Implement proper authorization checks per resource

### OWASP API3: Injection / Input Validation

**Rule INPUT_001** - Missing Input Validation
- **Severity**: HIGH
- **Issue**: Request body lacks validation constraints
- **Fix**: Define explicit schema with type constraints

**Rule INJECTION_001** - SQL Injection Risk
- **Severity**: CRITICAL
- **Issue**: String parameters without parameterized query documentation
- **Fix**: Use parameterized queries and document security controls

### OWASP API4: Data Exposure

**Rule EXPOSURE_001** - Sensitive Data Exposure
- **Severity**: HIGH
- **Issue**: Sensitive data potentially exposed in responses
- **Fix**: Remove or mask sensitive data; document protection measures

**Rule EXPOSURE_002** - Missing HTTPS
- **Severity**: CRITICAL
- **Issue**: No HTTPS server URL defined
- **Fix**: Use HTTPS URLs for all production servers

## Testing

Run unit tests:

```bash
cd backend
pytest tests/test_scanner.py -v

# With coverage
pytest tests/test_scanner.py --cov=. --cov-report=html
```

## Example: Scanning the Vulnerable API

```bash
# See the vulnerabilities
python backend/cli.py scan examples/vulnerable_api.yaml

# Output preview:
# ======================================================================
# OpenAPI Security Scan Report
# ======================================================================
#
# API: User Management API - VULNERABLE VERSION v1.0.0
# OpenAPI Version: 3.0.0
# Total Endpoints: 4
#
# SECURITY SCAN RESULTS
# ------
# Total Issues: 12
#   🔴 CRITICAL: 4
#   🟠 HIGH: 5
#   🟡 MEDIUM: 3
```

## Example: Scanning the Secure API

```bash
# See the secure implementation
python backend/cli.py scan examples/secure_api.yaml

# Output preview:
# ======================================================================
# OpenAPI Security Scan Report
# ======================================================================
#
# API: User Management API - SECURE VERSION v1.0.0
# OpenAPI Version: 3.0.0
# Total Endpoints: 5
#
# SECURITY SCAN RESULTS
# ------
# Total Issues: 0
# ✓ No security issues found!
```

## Next Steps (Planned Features)

### Phase 2: Dynamic Scanning
- Automated endpoint testing
- Runtime security validation
- Response payload analysis

### Phase 3: CI/CD Integration
- GitHub Actions integration
- GitLab CI templates
- Jenkins plugin

### Phase 4: Advanced Features
- Custom rule engine
- Machine learning anomaly detection
- Compliance mapping (PCI-DSS, HIPAA, SOC2)
- Automated remediation suggestions

## Best Practices for OpenAPI Spec Generation

### 1. Define Security Schemes First

```yaml
components:
  securitySchemes:
    oauth2:
      type: oauth2
      flows:
        implicit:
          authorizationUrl: https://auth.example.com/oauth
          scopes:
            read: Read access
            write: Write access
```

### 2. Use HTTPS Servers

```yaml
servers:
  - url: https://api.example.com/v1
    description: Production
  - url: https://staging.example.com/v1
    description: Staging
```

### 3. Define Input Validation

```yaml
parameters:
  - name: userId
    in: path
    required: true
    schema:
      type: string
      format: uuid
      pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
```

### 4. Document Error Responses

```yaml
responses:
  '401':
    description: Unauthorized - Authentication required
  '403':
    description: Forbidden - Insufficient permissions
  '404':
    description: Not found
```

### 5. Validate Sensitive Data

```yaml
schema:
  type: object
  properties:
    userId:
      type: string
      format: uuid
    # DON'T expose sensitive data
    # password: ... (remove)
    # apiKey: ...   (remove)
```

## Documentation

- **[Getting Started](docs/GETTING_STARTED.md)** - 5-minute setup guide
- **[OpenAPI Guide](docs/OPENAPI_GUIDE.md)** - How to write secure OpenAPI specs
- **[Security Rules](docs/SECURITY_RULES.md)** - Detailed rule documentation
- **[API Reference](docs/API_REFERENCE.md)** - REST API endpoints
- **[MCP Security](docs/MCP_SECURITY.md)** - MCP server scanning guide (NEW!)
- **[LLM Analysis](docs/LLM_ANALYSIS.md)** - Claude AI integration guide (NEW!)
- **[Deployment](docs/DEPLOYMENT.md)** - Docker, K8s, AWS, GCP, Azure guides
- **[GitHub Setup](docs/SETUP_GITHUB.md)** - Portfolio optimization for interviews
- **[Contributing](docs/CONTRIBUTING.md)** - How to contribute

## Contributing

This is a portfolio project. Contributions, feedback, and ideas are welcome!

## License

MIT License - See LICENSE file

## Contact

For questions about this project, reach out to [@your-github](https://github.com/yourprofile)

---

**Built with security in mind for API security engineers** 🔐
