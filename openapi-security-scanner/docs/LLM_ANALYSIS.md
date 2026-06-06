# LLM-Powered Security Analysis Guide

## What's Included

The OpenAPI Security Scanner now integrates **Claude AI** to provide:

1. **Intelligent Vulnerability Explanations** - Understand WHAT and WHY, not just THAT
2. **Actionable Fix Recommendations** - Step-by-step remediation with code examples
3. **Executive Summaries** - Business impact and prioritized action items
4. **Best Practice Guidance** - Tailored recommendations for your API

---

## Setup & Configuration

### 1. Get Claude API Key

1. Visit [console.anthropic.com](https://console.anthropic.com)
2. Sign up for free tier or create paid account
3. Create new API key from dashboard
4. Add to environment:

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
```

Or create `.env` file:
```
ANTHROPIC_API_KEY=sk-ant-...
```

### 2. Install Dependencies

```bash
# Update requirements
pip install anthropic

# Or reinstall from requirements.txt
pip install -r backend/requirements.txt
```

### 3. Verify Setup

```bash
python -c "import anthropic; print('Claude SDK installed!')"
```

---

## Using LLM-Enhanced Scanning

### Method 1: REST API with LLM Analysis

```bash
curl -X POST http://localhost:5000/api/scan/with-llm \
  -H "Content-Type: application/json" \
  -d '{
    "spec_input": "openapi: 3.0.0\n..."
  }'
```

Response includes:
```json
{
  "success": true,
  "results": {
    "original_results": {...},
    "llm_analysis": {
      "issues_explained": [
        {
          "rule_id": "AUTH_001",
          "title": "Missing Authentication",
          "explanation": "Your API has no way to verify who is making requests...",
          "fix": "1. Add OAuth2 configuration...\n2. Define scopes..."
        }
      ],
      "summary": "Executive summary of findings and priority actions..."
    }
  }
}
```

### Method 2: CLI with LLM Enhancement

```bash
# Scan with full LLM analysis
python backend/cli.py scan vulnerabilities.yaml --with-llm

# Output includes:
# - Detailed explanations
# - Step-by-step fixes
# - Executive summary
```

### Method 3: Python Integration

```python
from llm_analyzer import LLMAnalyzer

analyzer = LLMAnalyzer()

# Get plain-language explanation
explanation = analyzer.llm.explain_vulnerability(
    issue_title="Missing Authentication",
    issue_description="No security schemes defined",
    severity="CRITICAL"
)
print(explanation)

# Get actionable fix
fix = analyzer.llm.generate_fix(
    issue_title="Missing Authentication",
    issue_description="No security schemes defined",
    technology_stack="Node.js/Express"
)
print(fix)
```

---

## Example: LLM Analysis Output

### Issue: Missing HTTPS Enforcement

**Traditional Output:**
```
RULE: EXPOSURE_002
SEVERITY: CRITICAL
TITLE: Missing HTTPS Enforcement
PATH: $.servers
DESCRIPTION: No HTTPS server URL defined in specification
```

**LLM Enhanced Output:**
```
EXPLANATION:
Your API is currently configured to allow unencrypted HTTP connections. 
This means anyone on the network between your clients and server can 
intercept and read sensitive data including user credentials, tokens, 
and personal information.

Real-world impact: An attacker on a coffee shop WiFi could see passwords 
being transmitted in plain text.

STEP-BY-STEP FIX:
1. Acquire SSL/TLS certificate (Let's Encrypt is free)
2. Install certificate on your server
3. Configure server to redirect HTTP to HTTPS
4. Update OpenAPI spec:

servers:
  - url: https://api.example.com/v1  # Change from http://
    description: Production

5. Test: curl https://api.example.com/health (should work)
6. Test: curl http://api.example.com/health (should redirect)

VERIFICATION:
- SSL Labs test: https://www.ssllabs.com/
- Chrome DevTools: Should show 🔒 padlock
- Certificate valid for your domain
```

---

## LLM Analysis Features

### 1. Explain Vulnerabilities

```python
# Plain English explanation
explanation = analyzer.llm.explain_vulnerability(
    issue_title="Broken Object Level Authorization",
    issue_description="Endpoint /users/{id} lacks authorization checks",
    severity="CRITICAL",
    context="REST API for user management system"
)
```

Output:
```
BOLA (Broken Object Level Authorization) means the API doesn't verify 
that users can only access their own data. An attacker could change the ID 
in the URL to view another user's profile, payments, or private messages.

Example attack:
- User A logs in, URL shows: /users/123/profile
- Attacker changes to: /users/124/profile
- Gets access to User B's private data

Business Impact: $50k+ GDPR fines, customer trust loss, data breach
```

### 2. Generate Fixes with Code

```python
fix = analyzer.llm.generate_fix(
    issue_title="Broken Object Level Authorization",
    issue_description="Endpoint /users/{id} lacks authorization checks",
    technology_stack="Python/FastAPI"
)
```

Output:
```
ROOT CAUSE:
Endpoint doesn't validate that the logged-in user owns the resource 
being accessed.

STEP-BY-STEP FIX:

1. Get current user from token
2. Fetch the resource
3. Compare owner with current user
4. Return 403 if mismatch

CODE EXAMPLE:

from fastapi import FastAPI, Depends, HTTPException, status

app = FastAPI()

@app.get("/users/{user_id}")
async def get_user(user_id: int, current_user = Depends(get_current_user)):
    user = db.get_user(user_id)
    
    # Authorization check
    if user.id != current_user.id and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot access this user's data"
        )
    
    return user

TESTING:
- Test 1: User accesses own profile (should succeed)
- Test 2: User accesses other profile (should return 403)
- Test 3: Admin accesses any profile (should succeed)
```

### 3. Executive Summaries

```python
summary = analyzer.llm.create_remediation_summary(
    issues=scan_results['security_scan']['issues'],
    api_type="REST API"
)
```

Output:
```
SECURITY ASSESSMENT

Risk Level: 🔴 CRITICAL

OVERVIEW:
Your API has 8 security issues including 3 critical vulnerabilities. 
Deployment to production is NOT recommended until addressed.

TOP 3 PRIORITY FIXES:

1. [CRITICAL] Add Authentication
   Impact: Prevent unauthorized access
   Effort: 2-4 hours
   Do this first!

2. [CRITICAL] Enforce HTTPS
   Impact: Protect data in transit
   Effort: 1-2 hours
   Quick win

3. [HIGH] Add Input Validation
   Impact: Prevent injection attacks
   Effort: 4-8 hours

REMEDIATION TIMELINE:
- Week 1: Authentication + HTTPS (4-6 hours)
- Week 2: Input validation (4-8 hours)
- Week 3: Testing + deployment

SUCCESS METRICS:
- Zero CRITICAL issues
- 100% endpoints authenticated
- Rate limiting on all endpoints
- Full audit logging active
```

### 4. Best Practices

```python
best_practices = analyzer.llm.suggest_best_practices(
    api_context="E-commerce REST API for payment processing, "
                "serves 1M daily requests, handles credit card data"
)
```

Output:
```
TOP 5 SECURITY BEST PRACTICES FOR YOUR API

1. PCI-DSS COMPLIANCE
   Why: You handle payment card data
   How: Encrypt data in transit and at rest, 
        don't store card numbers, use tokenization
   Verify: Run PCI-DSS compliance scan

2. RATE LIMITING
   Why: Protect against DDoS and brute force attacks
   How: Limit requests per user/IP (100/minute for users, 
        1000/minute for admin)
   Verify: Simulate high traffic, check rate limit headers

3. API KEY ROTATION
   Why: Compromised keys need quick revocation
   How: Rotate keys every 90 days, notify users before expiry
   Verify: Track key age in dashboard

4. WAF (Web Application Firewall)
   Why: Payment processing is high-value target
   How: Deploy AWS WAF or Cloudflare, block SQL injection patterns
   Verify: Test with OWASP ZAP

5. INCIDENT RESPONSE PLAN
   Why: Even secure APIs get breached
   How: Document response procedure, test quarterly
   Verify: Run breach simulation drill
```

---

## Cost Considerations

### Claude API Pricing

- **Free tier**: $5 credits/month
- **Pay-as-you-go**: ~$0.003 per 1K input tokens
- **Token usage per scan**: 
  - Simple issue: 200-500 tokens
  - Complex API: 2,000-5,000 tokens

### Cost Optimization

```python
# Strategy 1: Limit issues analyzed (top 3)
issues = scan_results['issues'][:3]  # Only analyze top 3

# Strategy 2: Cache results
@cache.cached(timeout=86400)  # Cache for 24 hours
def analyze_spec(spec_hash):
    return llm_analyzer.analyze_with_llm(spec)

# Strategy 3: Use batching
analyzer.batch_analyze(specs=[spec1, spec2, spec3])

# Strategy 4: Basic tier for explanations, premium for fixes
if is_critical_issue:
    get_detailed_fix()  # Use Claude
else:
    get_template_fix()  # Use template
```

---

## Integration Examples

### GitHub Actions CI/CD

```yaml
- name: Security Scan with LLM Analysis
  run: |
    python cli.py scan openapi.yaml --with-llm --output report.md
    
    # Fail on critical issues
    if grep -q "CRITICAL" report.md; then
      echo "Critical security issues found!"
      cat report.md
      exit 1
    fi
```

### Slack Notifications

```python
from slack_sdk import WebClient

def send_scan_results_to_slack(results):
    client = WebClient(token=os.environ['SLACK_BOT_TOKEN'])
    
    summary = results['llm_analysis']['summary']
    
    client.chat_postMessage(
        channel="#security-alerts",
        text=f"🔒 API Security Scan Results\n\n{summary}"
    )
```

### Web Dashboard Integration

```javascript
// React component
async function ScanWithLLM() {
  const response = await fetch('/api/scan/with-llm', {
    method: 'POST',
    body: JSON.stringify({ spec_input: openApiSpec })
  });
  
  const { results } = await response.json();
  
  return (
    <div>
      <h2>Security Analysis</h2>
      {results.llm_analysis.issues_explained.map(issue => (
        <IssueCard 
          title={issue.title}
          explanation={issue.explanation}
          fix={issue.fix}
        />
      ))}
      <ExecutiveSummary text={results.llm_analysis.summary} />
    </div>
  );
}
```

---

## Best Practices for LLM Analysis

### 1. Review LLM Output
- LLM provides guidance, not gospel
- Always verify recommendations
- Check for outdated advice

### 2. Provide Context
```python
# More context = better analysis
explanation = analyzer.llm.explain_vulnerability(
    issue_title="Missing Rate Limiting",
    issue_description="Endpoint /search lacks rate limiting",
    context="Search endpoint used by mobile app with 1M daily users, " +
            "can be expensive database queries, used in public marketing"
)
```

### 3. Combine with Human Review
- LLM explanations → team discussion
- LLM fixes → security team review
- LLM best practices → tailor to your company

### 4. Cache Results
```python
# Don't re-analyze same spec
CACHE[spec_hash] = llm_analyzer.analyze_with_llm(spec)
```

---

## Troubleshooting

### Issue: API Key Not Working
```
Error: Invalid API key
```
**Solution:**
```bash
# Check key is set
echo $ANTHROPIC_API_KEY

# Verify key format (should start with sk-ant-)
# Check it's not in quotes in env: export KEY="sk-ant-..." (wrong, extra quotes)
```

### Issue: Rate Limiting
```
Error: 429 Too Many Requests
```
**Solution:**
- Anthropic free tier has rate limits
- Wait between requests
- Use caching for repeated specs
- Consider paid tier

### Issue: Timeout
```
Error: Request timeout after 30s
```
**Solution:**
- Increase timeout in config
- Reduce complexity (analyze fewer issues)
- Use smaller specs

---

## Advanced Usage

### Custom Analysis Prompts

```python
def custom_analysis(spec, custom_prompt):
    """Use Claude for custom security analysis"""
    message = client.messages.create(
        model="claude-3-5-sonnet-20241022",
        max_tokens=1000,
        messages=[
            {
                "role": "user",
                "content": f"Analyze this API spec for compliance with {custom_prompt}:\n\n{spec}"
            }
        ]
    )
    return message.content[0].text

# Example
compliance_analysis = custom_analysis(
    spec=openapi_spec,
    custom_prompt="PCI-DSS v3.2.1 requirements"
)
```

### Multi-Language Support

```python
def explain_in_language(issue, language="spanish"):
    """Get explanation in different languages"""
    return analyzer.llm.explain_vulnerability(
        issue_title=issue['title'],
        issue_description=issue['description'],
        severity=issue['severity'],
        context=f"Please respond in {language}"
    )
```

---

## Next Steps

1. **Set up API key** - Get free Claude credits
2. **Try it out** - Run a scan with --with-llm flag
3. **Review output** - See explanations and fixes
4. **Integrate** - Add to your CI/CD pipeline
5. **Share feedback** - Tell us what works!

---

**Let Claude help secure your APIs! 🤖🔐**
