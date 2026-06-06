# Security Rules Documentation

Complete reference for all security rules implemented in the OpenAPI Security Scanner.

## Overview

The scanner implements **17 security rules** covering the OWASP API Security Top 10 and industry best practices. Rules are organized by category and severity.

---

## OWASP API1: Broken Authentication

### AUTH_001 - Missing Authentication

**Severity:** 🔴 CRITICAL

**Category:** OWASP API1: Broken Authentication

**Description:**
API endpoint does not define any authentication mechanism at either the global or endpoint level.

**When it triggers:**
- No security schemes defined in `components.securitySchemes`
- No global `security` requirement specified
- Endpoint lacks `security` configuration

**Why it matters:**
Without authentication, anyone can access your API endpoints. This is a critical vulnerability that allows unauthorized access to sensitive data and operations.

**Fix:**
1. Define security schemes in components:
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
```

2. Apply globally or per endpoint:
```yaml
security:
  - oauth2: [read]
```

**Related Standards:** OWASP API1, CWE-287

---

### AUTH_002 - Weak API Key Security

**Severity:** 🟠 HIGH

**Category:** OWASP API1: Broken Authentication

**Description:**
API uses weak authentication mechanisms like basic auth or unencrypted API keys without guaranteed HTTPS enforcement.

**When it triggers:**
- API Key stored in headers without encryption guarantee
- Basic HTTP authentication without HTTPS
- Weak authentication schemes without security context

**Why it matters:**
- Basic auth transmits credentials in Base64 (easily decoded)
- API Keys in headers can be intercepted if HTTPS not enforced
- Attackers can impersonate users with stolen credentials

**Fix:**
1. Use OAuth 2.0:
```yaml
securitySchemes:
  oauth2:
    type: oauth2
    flows:
      authorizationCode:
        authorizationUrl: ...
        tokenUrl: ...
```

2. Use Bearer tokens (JWT):
```yaml
securitySchemes:
  bearerAuth:
    type: http
    scheme: bearer
    bearerFormat: JWT
```

3. Enforce HTTPS for all servers:
```yaml
servers:
  - url: https://api.example.com
```

**Related Standards:** OWASP API1, CWE-522

---

## OWASP API2: Broken Object Level Authorization (BOLA)

### BOLA_001 - Broken Object Level Authorization

**Severity:** 🔴 CRITICAL

**Category:** OWASP API2: Broken Object Level Authorization

**Description:**
Endpoint accepts resource identifiers in the path or parameters but lacks proper authorization validation to ensure users only access their own resources.

**When it triggers:**
- Endpoint has path parameters like `{id}`, `{userId}`, `{resourceId}`
- DELETE/PUT/GET operations on resource endpoints
- No security requirement specified or explicitly disabled (`security: []`)

**Why it matters:**
BOLA is one of the most common API vulnerabilities. Attackers can:
- View other users' data by changing IDs in URLs
- Modify or delete other users' resources
- Access administrative functions

**Example of vulnerability:**
```yaml
/users/{id}:
  get:
    security: []  # Explicitly disabled - VULNERABILITY!
    parameters:
      - name: id
        in: path
        schema: {type: string}
```

**Fix:**
1. Require authentication on resource endpoints:
```yaml
/users/{id}:
  get:
    security:
      - oauth2: [read:users]
```

2. Implement server-side authorization checks:
```yaml
/users/{id}:
  get:
    description: |
      Retrieve user by ID. 
      Users can only access their own profile.
      Admins can access any user profile.
```

3. Validate resource ownership in code before responding

**Related Standards:** OWASP API2, CWE-639

---

### AUTH_003 - Missing Authorization Validation

**Severity:** 🔴 CRITICAL

**Category:** OWASP API2

**Description:**
Endpoint has explicitly disabled authentication by setting `security: []` or lacks role-based access control (RBAC) definitions.

**When it triggers:**
- `security: []` on protected endpoints
- Missing `security` requirement for sensitive operations
- No scope definitions for role-based access

**Why it matters:**
Explicitly disabling security bypasses all authentication. This is often a mistake or debugging artifact left in production.

**Fix:**
Remove the `security: []` line or add proper security requirements:
```yaml
# Before (WRONG):
/admin:
  get:
    security: []

# After (CORRECT):
/admin:
  get:
    security:
      - oauth2: [admin]
```

**Related Standards:** OWASP API2, CWE-285

---

## OWASP API3: Injection / Input Validation

### INPUT_001 - Missing Input Validation

**Severity:** 🟠 HIGH

**Category:** OWASP API3: Injection

**Description:**
Request body or parameters lack validation constraints like type checking, length limits, or pattern matching.

**When it triggers:**
- Request body has no schema definition
- Parameters defined without type constraints
- String fields without length limits

**Why it matters:**
Without input validation, attackers can:
- Send malformed data that breaks the API
- Bypass business logic
- Prepare data for injection attacks

**Fix:**
Define strict schemas with constraints:
```yaml
requestBody:
  content:
    application/json:
      schema:
        type: object
        required: [username, email, password]
        properties:
          username:
            type: string
            minLength: 3
            maxLength: 50
            pattern: '^[a-zA-Z0-9_-]+$'
          email:
            type: string
            format: email
          password:
            type: string
            minLength: 12
```

**Related Standards:** OWASP API3, CWE-20

---

### INPUT_002 - Insufficient Data Type Validation

**Severity:** 🟡 MEDIUM

**Category:** OWASP API3: Injection

**Description:**
Parameter type validation is missing or too permissive (accepts any string instead of specific format).

**When it triggers:**
- Path parameter `{id}` defined as generic string without format
- No `pattern`, `format`, or other constraints
- Accepting too broad types

**Why it matters:**
- Allows invalid data formats
- Makes API less robust
- Can enable attacks using type confusion

**Fix:**
Add type-specific constraints:
```yaml
parameters:
  - name: userId
    in: path
    schema:
      type: string
      format: uuid
      pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
```

**Related Standards:** OWASP API3, CWE-20

---

### INJECTION_001 - SQL Injection Risk

**Severity:** 🔴 CRITICAL

**Category:** OWASP API3: Injection

**Description:**
String parameters are accepted without parameterized query documentation or sanitization guidance.

**When it triggers:**
- String `type` parameters without clear sanitization notes
- Search or filter parameters without documented protection

**Why it matters:**
SQL injection allows attackers to:
- Bypass authentication
- Extract sensitive data
- Modify or delete database records
- Execute arbitrary commands

**Fix:**
1. Document parameterized query usage:
```yaml
/search:
  get:
    parameters:
      - name: q
        in: query
        schema:
          type: string
          maxLength: 255
        description: |
          Search query. 
          Implementation note: Use parameterized queries.
          Never concatenate this value into SQL strings.
```

2. Never concatenate user input into queries:
```python
# WRONG
query = f"SELECT * FROM users WHERE name = '{search_term}'"

# CORRECT
query = "SELECT * FROM users WHERE name = %s"
db.execute(query, (search_term,))
```

**Related Standards:** OWASP API3, CWE-89

---

### INJECTION_002 - XXE/XML Injection Risk

**Severity:** 🟠 HIGH

**Category:** OWASP API3: Injection

**Description:**
XML content is accepted without restriction on external entities or DTD processing.

**When it triggers:**
- `application/xml` content type accepted
- No documentation about XXE protection
- XML parsing enabled without restrictions

**Why it matters:**
XXE (XML External Entity) attacks allow:
- Reading local files
- Server-side request forgery (SSRF)
- Denial of service

**Fix:**
1. Disable XML external entities:
```python
# Python
import xml.etree.ElementTree as ET
parser = ET.XMLParser()
parser.entity = {}  # Disable external entities

# Java
XMLConstants.ACCESS_EXTERNAL_DTD = ""
XMLConstants.ACCESS_EXTERNAL_SCHEMA = ""
```

2. Document the protection in spec:
```yaml
/upload:
  post:
    requestBody:
      content:
        application/xml:
          schema:
            type: object
          description: |
            XML payload. 
            Implementation note: External entities and DTD processing are disabled.
```

**Related Standards:** OWASP API3, CWE-611

---

## OWASP API4: Data Exposure

### EXPOSURE_001 - Sensitive Data Exposure

**Severity:** 🟠 HIGH

**Category:** OWASP API4: Excessive Data Exposure

**Description:**
Response schema contains fields that might expose sensitive information like passwords, tokens, or personal data.

**When it triggers:**
- Response includes fields with names like: `password`, `secret`, `token`, `apiKey`, `credit_card`, `ssn`, `email`, `phone`
- Sensitive data returned unnecessarily

**Why it matters:**
Exposing sensitive data:
- Violates privacy regulations (GDPR, CCPA)
- Increases attacker's information
- Enables account takeover
- Causes data breaches

**Fix:**
Remove sensitive fields from API responses:
```yaml
# WRONG - Don't return passwords!
responses:
  '200':
    content:
      application/json:
        schema:
          properties:
            password: {type: string}
            ssn: {type: string}

# CORRECT - Only return what's needed
responses:
  '200':
    content:
      application/json:
        schema:
          properties:
            userId: {type: string}
            username: {type: string}
            email: {type: string}
            # No password, SSN, etc.
```

**Related Standards:** OWASP API4, CWE-200

---

### EXPOSURE_002 - Missing HTTPS Enforcement

**Severity:** 🔴 CRITICAL

**Category:** OWASP API4: Sensitive Data Exposure

**Description:**
API servers do not enforce HTTPS protocol. At least one server URL uses HTTP instead of HTTPS.

**When it triggers:**
- Server URL starts with `http://` instead of `https://`
- No HTTPS server defined

**Why it matters:**
Without HTTPS:
- All data transmitted is unencrypted
- Attackers can intercept credentials, tokens, and data
- Man-in-the-middle attacks possible
- Violates security standards

**Fix:**
Always use HTTPS for all servers:
```yaml
servers:
  - url: https://api.example.com/v1
    description: Production
  - url: https://staging.example.com/v1
    description: Staging
  # NO HTTP URLs in production!
```

**Related Standards:** OWASP API4, CWE-295

---

## Additional Security Issues

### RATELIMIT_001 - Missing Rate Limiting

**Severity:** 🟠 HIGH

**Category:** OWASP API4: Rate Limiting

**Description:**
Endpoint lacks rate limiting or throttling controls documentation.

**Why it matters:**
Without rate limiting:
- Brute force attacks possible
- API abuse and DoS attacks
- System resource exhaustion
- Unfair usage

**Fix:**
Document rate limiting in OpenAPI:
```yaml
/api/endpoint:
  get:
    description: |
      Rate limit: 100 requests per minute
      
      Rate limit headers:
      - X-RateLimit-Limit: 100
      - X-RateLimit-Remaining: 99
      - X-RateLimit-Reset: 1609459200
    responses:
      '429':
        description: Rate limit exceeded
```

---

### MASS_ASSIGN_001 - Mass Assignment Vulnerability

**Severity:** 🟡 MEDIUM

**Category:** OWASP API6: Mass Assignment

**Description:**
Request schema allows extra fields via `additionalProperties: true` or lacks explicit property mapping.

**Why it matters:**
Mass assignment allows attackers to:
- Set admin flags or permissions
- Modify fields they shouldn't access
- Bypass access controls

**Fix:**
Explicitly deny additional properties:
```yaml
schema:
  type: object
  properties:
    username: {type: string}
    email: {type: string}
  additionalProperties: false  # Deny extras
```

---

### CORS_001 - Misconfigured CORS

**Severity:** 🟡 MEDIUM

**Category:** Security

**Description:**
CORS headers not documented or allow overly permissive origins like `*`.

**Fix:**
Document CORS policies:
```yaml
info:
  description: |
    CORS Policy:
    - Allowed Origins: https://trusted.example.com
    - Allowed Methods: GET, POST, PUT, DELETE
    - Allowed Credentials: true
```

---

### ERROR_HANDLING_001 - Insufficient Error Documentation

**Severity:** 🔵 LOW

**Category:** Best Practice

**Description:**
Error responses not properly documented with error codes and messages.

**Fix:**
Document all error responses:
```yaml
responses:
  '400':
    description: Bad request
  '401':
    description: Unauthorized
  '403':
    description: Forbidden
  '404':
    description: Not found
  '500':
    description: Internal server error
```

---

## How to Fix Issues

### Step-by-Step Process

1. **Identify the Issue**
   - Run scanner: `python cli.py scan spec.yaml`
   - Review the detailed findings

2. **Understand the Risk**
   - Read the description and "Why it matters" section
   - Assess impact on your API

3. **Implement the Fix**
   - Follow the code examples provided
   - Update your OpenAPI specification

4. **Verify the Fix**
   - Re-run the scanner
   - Confirm the issue is resolved

5. **Implement Backend Logic**
   - Update your API code to enforce security
   - Add proper validation and authentication

---

## Severity Scale

- 🔴 **CRITICAL** - Must fix immediately. High risk of exploitation.
- 🟠 **HIGH** - Fix ASAP. Significant security risk.
- 🟡 **MEDIUM** - Important. Address before production.
- 🔵 **LOW** - Nice to fix. Improves security posture.
- ⭐ **INFO** - Informational. Best practice recommendation.

---

## Reference

- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [OpenAPI Specification](https://spec.openapis.org/)
- [CWE Top 25](https://cwe.mitre.org/top25/)
- [NIST Secure Software Development Framework](https://csrc.nist.gov/projects/secure-software-development-framework/)
