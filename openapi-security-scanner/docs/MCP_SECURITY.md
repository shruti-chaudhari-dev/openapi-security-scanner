# MCP Security Scanner Documentation

## What is MCP?

**Model Context Protocol (MCP)** is an open protocol for connecting AI models to external resources and tools. It enables secure, standardized communication between LLMs and servers/services.

This scanner detects security vulnerabilities in MCP server configurations.

---

## MCP Security Vulnerabilities Checked

### Critical Issues

#### MCP_AUTH_001: Missing Authentication
- **Impact:** Unauthorized access to all MCP resources and tools
- **Fix:** Enable OAuth2, mTLS, or API key authentication
- **Risk Level:** Complete compromise of server

#### MCP_RESOURCE_001: Unrestricted Resource Access
- **Impact:** Users can access resources beyond their permission level
- **Fix:** Implement role-based access control (RBAC)
- **Risk Level:** Data breach and privilege escalation

#### MCP_TOOL_001: Dangerous Tool Operations
- **Impact:** Critical operations (delete, execute) without safeguards
- **Fix:** Add confirmation requirements and audit logging
- **Risk Level:** Accidental or intentional damage

#### MCP_ENV_001: Sensitive Environment Variables
- **Impact:** Secrets exposed in configuration
- **Fix:** Use secret management system (Vault, AWS Secrets Manager)
- **Risk Level:** Complete credential compromise

### High Severity Issues

#### MCP_AUTH_002: Weak Authentication
- Use deprecated auth methods
- **Fix:** Upgrade to OAuth2 or mTLS

#### MCP_RESOURCE_002: Missing Rate Limiting
- Resources vulnerable to DoS attacks
- **Fix:** Add rate limiting per resource

#### MCP_PROM_001: Prometheus Endpoint Exposed
- Metrics visible without authentication
- **Fix:** Add auth or restrict to internal network

---

## Example: Scanning an MCP Server

### 1. Create MCP Configuration

```yaml
# mcp-server-config.yaml
name: "Knowledge Base MCP"
version: "1.0.0"
description: "MCP server for accessing company knowledge base"

authentication:
  type: "oauth2"
  provider: "auth.company.com"
  scopes:
    - "read:documents"
    - "write:documents"

resources:
  - name: "documents"
    type: "collection"
    access_control:
      required: true
      roles:
        - "admin"
        - "manager"
    rate_limit: "100/minute"
    description: "Company documents database"

  - name: "analytics"
    type: "metrics"
    access_control:
      required: true
      roles:
        - "admin"
    rate_limit: "50/minute"
    description: "Usage analytics and metrics"

tools:
  - name: "search"
    description: "Search documents"
    operations:
      - "read_index"
      - "search_documents"
    requires_confirmation: false

  - name: "admin"
    description: "Administrative operations"
    operations:
      - "delete_all"
      - "rebuild_index"
    requires_confirmation: true

monitoring:
  sample_all_requests: true
  filter_sensitive_data: true
  
  prometheus:
    enabled: true
    requires_auth: true
    endpoint: "/internal/metrics"

environment:
  DATABASE_URL: "postgresql://localhost:5432/knowledge_base"
  CACHE_REDIS_URL: "redis://localhost:6379"
  API_KEY: "${AWS_SECRETSMANAGER:mcp-api-key}"
```

### 2. Scan the Configuration

**Using CLI:**
```bash
python cli.py scan-mcp mcp-server-config.yaml
```

**Using API:**
```bash
curl -X POST http://localhost:5000/api/scan/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "mcp_config": {
      "name": "Knowledge Base MCP",
      "authentication": {"type": "oauth2"},
      "resources": [...]
    }
  }'
```

### 3. Review Findings

```
MCP Security Scan Results:
========================

Server: Knowledge Base MCP v1.0.0

Issues Found: 0
  CRITICAL: 0
  HIGH: 0
  MEDIUM: 0

✓ All security checks passed!
```

---

## MCP Security Best Practices

### 1. Authentication
```yaml
authentication:
  type: "mTLS"  # or "oauth2", "api_key"
  certificate_path: "/etc/mcp/certs/server.crt"
  key_path: "/etc/mcp/certs/server.key"
  ca_path: "/etc/mcp/certs/ca.crt"
```

### 2. Resource Protection
```yaml
resources:
  - name: "critical_data"
    access_control:
      required: true
      roles: ["admin"]
      conditions:
        - "ip_whitelist"
        - "time_based_access"
    rate_limit: "10/minute"
    audit_logging: true
```

### 3. Tool Safeguards
```yaml
tools:
  - name: "delete_operation"
    requires_confirmation: true
    confirmation_method: "two_factor"
    audit_logging: "detailed"
    allowed_roles: ["super_admin"]
```

### 4. Secrets Management
```yaml
environment:
  # WRONG - Hardcoded secrets
  API_KEY: "sk-1234567890"
  
  # CORRECT - Use secret management
  API_KEY: "${AWS_SECRETSMANAGER:api-key}"
  DATABASE_PASSWORD: "${VAULT:secret/db/password}"
  SSL_CERT: "${HASHICORP_VAULT:cert/server}"
```

### 5. Monitoring
```yaml
monitoring:
  sample_all_requests: true
  filter_sensitive_data: true
  
  prometheus:
    enabled: true
    requires_auth: true
    endpoint: "/internal/metrics"
    allowed_ips:
      - "10.0.0.0/8"
```

---

## Integration with OpenAPI Scanner

You can convert MCP configurations to OpenAPI specs for additional scanning:

```bash
# Generate OpenAPI spec from MCP config
python cli.py convert-mcp-to-openapi mcp-config.yaml > openapi.yaml

# Then scan as OpenAPI spec
python cli.py scan openapi.yaml
```

This provides comprehensive security analysis of MCP servers:
1. MCP-specific vulnerabilities
2. API-level security issues
3. OpenAPI specification compliance

---

## MCP Security Checklist

Before deploying an MCP server:

- [ ] Authentication enabled (mTLS or OAuth2 preferred)
- [ ] All resources have access control
- [ ] Dangerous tools require confirmation
- [ ] Rate limiting configured on all resources
- [ ] Sensitive data filtering enabled
- [ ] Audit logging active
- [ ] Prometheus metrics protected
- [ ] Secrets not hardcoded
- [ ] SSL/TLS certificates valid
- [ ] Network policies configured
- [ ] Scanned with OpenAPI Security Scanner
- [ ] LLM remediation reviewed

---

## Example: Vulnerable MCP Server

```yaml
name: "Vulnerable MCP"
authentication:
  type: "none"  # ❌ CRITICAL: No authentication

resources:
  - name: "all_data"
    access_control:
      required: false  # ❌ CRITICAL: No access control
    # ❌ HIGH: No rate limiting
    description: "Everything is accessible"

tools:
  - name: "delete_all"
    operations:
      - "drop_database"
    requires_confirmation: false  # ❌ HIGH: No confirmation

monitoring:
  sample_all_requests: true
  filter_sensitive_data: false  # ❌ MEDIUM: Secrets in logs
  prometheus:
    enabled: true
    requires_auth: false  # ❌ MEDIUM: Metrics exposed

environment:
  DATABASE_PASSWORD: "secret123"  # ❌ HIGH: Hardcoded secrets
```

**Scan Results:**
```
Issues Found: 8
  CRITICAL: 3
  HIGH: 4
  MEDIUM: 1
```

---

## Example: Secure MCP Server

```yaml
name: "Secure MCP"
authentication:
  type: "mTLS"  # ✅ Strong authentication
  certificate_path: "/etc/mcp/certs/server.crt"
  ca_path: "/etc/mcp/certs/ca.crt"

resources:
  - name: "documents"
    access_control:
      required: true  # ✅ Access control enabled
      roles: ["reader", "writer"]
    rate_limit: "100/minute"  # ✅ Rate limiting
    audit_logging: true

tools:
  - name: "delete_document"
    requires_confirmation: true  # ✅ Confirmation required
    allowed_roles: ["admin"]

monitoring:
  sample_all_requests: true
  filter_sensitive_data: true  # ✅ Secrets filtered
  prometheus:
    enabled: true
    requires_auth: true  # ✅ Metrics protected

environment:
  DATABASE_PASSWORD: "${AWS_SECRETSMANAGER:db-password}"  # ✅ Secret management
  API_KEY: "${VAULT:secret/api-key}"
```

**Scan Results:**
```
Issues Found: 0

✓ All security checks passed!
```

---

## Support

For MCP-related questions:
- [MCP Specification](https://modelcontextprotocol.io/)
- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/security)
- GitHub Issues

---

**Secure your MCP servers! 🔐**
