# Example: Using MCP and LLM Features

## Example 1: Scanning a Vulnerable MCP Server

### Step 1: Load the vulnerable MCP config
```bash
cat examples/vulnerable_mcp_config.json
```

Output:
```json
{
  "name": "Vulnerable MCP Server",
  "authentication": {
    "type": "none"
  },
  "resources": [
    {
      "name": "all_data",
      "access_control": {
        "required": false
      }
    }
  ],
  "tools": [
    {
      "name": "dangerous_ops",
      "operations": ["delete_all", "drop_database"],
      "requires_confirmation": false
    }
  ],
  "environment": {
    "DATABASE_PASSWORD": "hardcoded_password_123",
    "API_KEY": "sk-12345-hardcoded"
  }
}
```

### Step 2: Scan using REST API
```bash
curl -X POST http://localhost:5000/api/scan/mcp \
  -H "Content-Type: application/json" \
  -d @examples/vulnerable_mcp_config.json
```

Response:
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
      },
      {
        "rule_id": "MCP_RESOURCE_001",
        "severity": "CRITICAL",
        "title": "Unrestricted Resource Access",
        "description": "Resource access control is disabled",
        "affected_component": "all_data",
        "recommendation": "Enable access_control and define roles"
      },
      {
        "rule_id": "MCP_TOOL_001",
        "severity": "HIGH",
        "title": "Dangerous Tool Operations Without Safeguards",
        "description": "Tool 'dangerous_ops' lacks confirmation and audit logging",
        "affected_component": "dangerous_ops",
        "recommendation": "Set requires_confirmation: true and enable audit_logging"
      },
      {
        "rule_id": "MCP_ENV_001",
        "severity": "CRITICAL",
        "title": "Sensitive Data in Environment Variables",
        "description": "Hardcoded secrets in environment configuration",
        "affected_component": "environment",
        "recommendation": "Use secret management (AWS Secrets Manager, Vault)"
      }
    ],
    "statistics": {
      "total": 4,
      "critical": 3,
      "high": 1,
      "medium": 0,
      "low": 0,
      "info": 0
    }
  }
}
```

### Step 3: Scan the secure version
```bash
curl -X POST http://localhost:5000/api/scan/mcp \
  -H "Content-Type: application/json" \
  -d @examples/secure_mcp_config.json
```

Response:
```json
{
  "success": true,
  "scan_type": "mcp",
  "security_scan": {
    "issues": [],
    "statistics": {
      "total": 0,
      "critical": 0,
      "high": 0,
      "medium": 0,
      "low": 0,
      "info": 0
    }
  }
}
```

---

## Example 2: LLM-Powered Analysis

### Step 1: Set up Claude API
```bash
# Get API key from https://console.anthropic.com
export ANTHROPIC_API_KEY="sk-ant-..."

# Verify it's set
echo $ANTHROPIC_API_KEY
```

### Step 2: Scan with LLM analysis
```bash
curl -X POST http://localhost:5000/api/scan/with-llm \
  -H "Content-Type: application/json" \
  -d '{
    "spec_input": "openapi: 3.0.0\ninfo:\n  title: Vulnerable API\n  version: 1.0\npaths:\n  /users:\n    get:\n      summary: List users\n      responses:\n        200:\n          description: Success"
  }'
```

Response:
```json
{
  "success": true,
  "results": {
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
          "explanation": "Your API currently has no way to verify who is making requests. This means anyone on the internet can access your /users endpoint and see all user data. In a real attack, someone could:\n\n1. Write an automated script to download all user records\n2. Extract personal information, email addresses, phone numbers\n3. Use this data for phishing, identity theft, or social engineering\n\nBusiness Impact:\n- GDPR fines: Up to €20 million or 4% of revenue\n- Customer trust damage\n- Potential lawsuits from affected users\n- Reputational harm in industry",
          "fix": "STEP 1: Choose an authentication method\nOptions:\n- OAuth2 (most popular for REST APIs)\n- API Keys (simpler, good for internal APIs)\n- mTLS (strongest, good for microservices)\n\nRECOMMENDATION: Use OAuth2 for public APIs\n\nSTEP 2: Add to OpenAPI spec\n\ncomponents:\n  securitySchemes:\n    oauth2:\n      type: oauth2\n      flows:\n        authorizationCode:\n          authorizationUrl: https://auth.example.com/oauth/authorize\n          tokenUrl: https://auth.example.com/oauth/token\n          scopes:\n            read:users: Read user data\n            write:users: Modify user data\n\nSTEP 3: Apply to all endpoints\n\npaths:\n  /users:\n    get:\n      security:\n        - oauth2: [read:users]\n      ...\n\nSTEP 4: Implement on server (example: Python/FastAPI)\n\nfrom fastapi import Depends, HTTPException\nfrom fastapi.security import HTTPBearer, HTTPAuthCredentials\n\nsecurity = HTTPBearer()\n\n@app.get(\"/users\")\nasync def get_users(credentials: HTTPAuthCredentials = Depends(security)):\n    token = credentials.credentials\n    user = await verify_oauth_token(token)\n    if not user:\n        raise HTTPException(status_code=401, detail=\"Invalid token\")\n    return get_all_users()\n\nSTEP 5: Test authentication\n\ncurl -H \"Authorization: Bearer <token>\" http://localhost:8000/users\n# Should work with valid token\n\ncurl http://localhost:8000/users\n# Should return 401 Unauthorized\n\nTesting with OAuth2:\n1. Get token from auth server\n2. Include in Authorization header\n3. Verify endpoint rejects requests without token"
        }
      ],
      "summary": "Your API has 1 CRITICAL issue that must be fixed before production.\n\n🔴 CRITICAL: Missing Authentication - Complete API compromise\n\nRISK LEVEL: Severe - Anyone can access all data\n\nRECOMMENDED ACTION:\n1. Implement OAuth2 authentication immediately (2-4 hours)\n2. Add security schemes to OpenAPI (30 minutes)\n3. Test thoroughly (1-2 hours)\n4. Deploy to staging, then production (1 hour)\n\nTIMELINE: Fix this week before any public deployment\n\nBUSINESS IMPACT:\nWithout authentication:\n- Regulatory fines: $$$\n- Data breach liability: $$$\n- Customer trust: Lost\n- Insurance implications: Major"
    }
  }
}
```

### Step 3: Use LLM output in your workflow

**For developers:**
```bash
# Show explanations and fixes to developers
echo "LLM Analysis:" && curl ... | jq '.results.llm_analysis.issues_explained[0].fix'
```

**For security reviews:**
```bash
# Generate executive summary for stakeholders
curl ... | jq '.results.llm_analysis.summary'
```

**For CI/CD integration:**
```bash
# Fail if critical issues and no fixes in progress
if jq -e '.results.llm_analysis.summary | contains("CRITICAL")' response.json; then
  echo "Critical issues found - blocking deployment"
  exit 1
fi
```

---

## Example 3: Comparing Vulnerable vs Secure APIs with LLM

### Scan Vulnerable API:
```bash
python backend/cli.py scan examples/vulnerable_api.yaml --with-llm > vulnerable_report.txt
```

Output excerpt:
```
VULNERABILITY ANALYSIS (LLM-Powered)

Issue 1: Missing Authentication
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Severity: CRITICAL
Explanation: Your API has zero authentication, meaning anyone can...
Fix: Add OAuth2 as described in OWASP recommendations...
Business Impact: $50k+ GDPR fines, customer data exposed

Issue 2: Missing HTTPS
━━━━━━━━━━━━━━━━━━━━━━━
Severity: CRITICAL
Explanation: Data transmitted unencrypted, anyone on network can intercept...
Fix: Enable SSL/TLS certificates, update server configuration...
Business Impact: Password compromise, credential theft

EXECUTIVE SUMMARY
━━━━━━━━━━━━━━━━━
Risk: 🔴 CRITICAL - Unsafe for production
Timeline: Fix within 24-48 hours
Priority: 1, 2, 3 (3 critical issues)
Estimated Effort: 8-12 development hours
```

### Scan Secure API:
```bash
python backend/cli.py scan examples/secure_api.yaml --with-llm > secure_report.txt
```

Output excerpt:
```
VULNERABILITY ANALYSIS (LLM-Powered)

✅ ALL SECURITY CHECKS PASSED

BEST PRACTICES IDENTIFIED
━━━━━━━━━━━━━━━━━━━━━━━━

✓ OAuth2 Authentication Enabled
  Implementation: Authorization Code Flow
  Impact: Strong user identification and authorization

✓ HTTPS Enforced
  Certificate: Valid for api.secure.com
  Impact: Data encrypted in transit

✓ Input Validation
  Coverage: All parameters and request bodies
  Impact: SQL injection and XXE attacks prevented

✓ RBAC Implemented
  Roles: admin, user, guest
  Impact: Users can only access their own data

RECOMMENDATIONS FOR FURTHER HARDENING
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. Add request signing for webhook callbacks
2. Implement request ID tracking for audit logs
3. Consider API rate limiting per endpoint
4. Add API versioning strategy
```

---

## Example 4: Programmatic Usage

```python
from llm_analyzer import LLMAnalyzer, LLMRemediationEngine
from security_rules import SecurityRulesEngine
from openapi_validator import OpenAPIValidator

# Initialize
validator = OpenAPIValidator()
security_engine = SecurityRulesEngine()
llm_analyzer = LLMAnalyzer()

# Load and scan API
spec_dict, _, _ = validator.parse_spec("openapi: 3.0.0...")
security_issues = security_engine.scan(spec_dict)

# Get explanations
for issue in security_issues[:3]:  # Top 3 issues only
    explanation = llm_analyzer.llm.explain_vulnerability(
        issue_title=issue.title,
        issue_description=issue.description,
        severity=issue.severity.value
    )
    print(f"\n{issue.title}:\n{explanation}\n")

# Get fixes
    fix = llm_analyzer.llm.generate_fix(
        issue_title=issue.title,
        issue_description=issue.description,
        technology_stack="Node.js/Express"
    )
    print(f"Fix:\n{fix}\n")

# Get executive summary
summary = llm_analyzer.llm.create_remediation_summary(
    issues=[i.to_dict() for i in security_issues],
    api_type="REST API"
)
print(f"\nExecutive Summary:\n{summary}")
```

---

## Example 5: GitHub Actions CI/CD Integration

```yaml
# .github/workflows/security-scan.yml
name: Security Scan

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    
    steps:
      - uses: actions/checkout@v2
      
      - name: Set up Python
        uses: actions/setup-python@v2
        with:
          python-version: '3.11'
      
      - name: Install dependencies
        run: |
          pip install -r backend/requirements.txt
      
      - name: Run security scan with LLM analysis
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          python backend/cli.py scan openapi.yaml --with-llm --output scan-report.md
      
      - name: Upload report
        uses: actions/upload-artifact@v2
        with:
          name: security-scan-report
          path: scan-report.md
      
      - name: Check for critical issues
        run: |
          if grep -q "🔴 CRITICAL" scan-report.md; then
            echo "Critical security issues found!"
            cat scan-report.md
            exit 1
          fi
      
      - name: Comment on PR
        if: github.event_name == 'pull_request'
        uses: actions/github-script@v6
        with:
          script: |
            const fs = require('fs');
            const report = fs.readFileSync('scan-report.md', 'utf8');
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: `## 🔐 Security Scan Report\n\n${report}`
            });
```

---

## Tips for Using MCP and LLM Features

1. **Set up API key once** - Export ANTHROPIC_API_KEY in your environment
2. **Cost control** - LLM analysis costs ~$0.003 per issue, scanner limits to top 3
3. **Cache results** - Same spec returns same analysis, useful for repeated scans
4. **Review LLM output** - AI provides guidance, always verify critical recommendations
5. **Test before deploying** - Use examples first to understand capabilities

---

**Ready to secure your APIs with AI? 🚀**
