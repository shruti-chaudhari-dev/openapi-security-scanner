# Getting Started with OpenAPI Security Scanner

Get up and running in 5 minutes!

## Prerequisites

- Python 3.8 or higher
- pip or conda package manager
- Git (optional, for cloning)

## Installation

### 1. Clone or Download the Project

```bash
git clone https://github.com/yourusername/openapi-security-scanner.git
cd openapi-security-scanner
```

### 2. Create Virtual Environment

**On macOS/Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

**On Windows:**
```bash
python -m venv venv
venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r backend/requirements.txt
```

---

## Quick Start: CLI Usage

### Scan a Local File

```bash
python backend/cli.py scan examples/vulnerable_api.yaml
```

Output:
```
[*] Parsing OpenAPI specification...
[+] Format detected: yaml
[+] API: User Management API - VULNERABLE VERSION v1.0.0
...
Total Issues: 6
  🔴 CRITICAL: 4
  🟠 HIGH: 2
```

### Scan from URL

```bash
python backend/cli.py scan https://api.example.com/openapi.json
```

### Output as JSON Report

```bash
python backend/cli.py scan examples/vulnerable_api.yaml --format json
```

### Save Report to File

```bash
python backend/cli.py scan examples/vulnerable_api.yaml --output report.txt
```

---

## Quick Start: REST API

### Start the Server

```bash
python backend/app.py
```

Server starts on `http://localhost:5000`

### Health Check

```bash
curl http://localhost:5000/api/health
```

Response:
```json
{
  "status": "healthy",
  "service": "OpenAPI Security Scanner",
  "version": "1.0.0"
}
```

### Scan via API

```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "spec_input": "openapi: 3.0.0\ninfo:\n  title: Test\n  version: 1.0\npaths: {}"
  }'
```

Response:
```json
{
  "success": true,
  "spec_summary": {...},
  "security_scan": {
    "issues": [...],
    "statistics": {"total": 0, ...}
  }
}
```

### Get Available Rules

```bash
curl http://localhost:5000/api/rules
```

---

## Example Workflow

### 1. Scan Your API Spec

```bash
python backend/cli.py scan my-api.yaml
```

### 2. Review Findings

The report shows:
- Total issues by severity
- Detailed description for each issue
- Affected endpoints
- Recommendations to fix

### 3. Fix Issues

Update your OpenAPI spec based on recommendations.

Example: Adding OAuth2 security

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

security:
  - oauth2: [read, write]
```

### 4. Re-scan to Verify

```bash
python backend/cli.py scan my-api.yaml
```

---

## Running Tests

```bash
cd backend
pytest tests/test_scanner.py -v
```

With coverage:
```bash
pytest tests/test_scanner.py --cov=. --cov-report=html
```

---

## Project Structure

```
openapi-security-scanner/
├── backend/              # Python backend
│   ├── app.py           # Flask REST API
│   ├── cli.py           # CLI tool
│   ├── security_rules.py # Security rules engine
│   ├── openapi_validator.py # OpenAPI parser
│   ├── config.py        # Configuration
│   └── requirements.txt  # Python dependencies
├── examples/            # Example specs
│   ├── vulnerable_api.yaml # Intentionally vulnerable
│   └── secure_api.yaml  # Secure implementation
├── tests/               # Test suite
├── docs/                # Documentation
│   ├── SECURITY_RULES.md
│   ├── API_REFERENCE.md
│   └── OPENAPI_GUIDE.md
└── README.md
```

---

## Common Tasks

### Generate a New OpenAPI Spec

Use the OpenAPI Generator:
```bash
# Generate spec from Swagger Editor
# Visit: https://editor.swagger.io
# Or use Postman, Stoplight, etc.
```

See [OPENAPI_GUIDE.md](docs/OPENAPI_GUIDE.md) for detailed spec generation guide.

### Add Custom Security Rules

Edit `backend/security_rules.py`:

```python
class SecurityRulesEngine:
    RULES = {
        'CUSTOM_001': {
            'title': 'Your Rule',
            'description': 'What it checks',
            'severity': SeverityLevel.HIGH,
            'category': 'Custom'
        }
    }
    
    def check_custom_rule(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
        # Implement your check logic
        pass
```

### Integrate with CI/CD

**GitHub Actions:**
```yaml
- name: Scan OpenAPI Spec
  run: |
    python backend/cli.py scan openapi.yaml --format json > report.json
    # Fail if critical issues found
```

**GitLab CI:**
```yaml
scan_api:
  script:
    - python backend/cli.py scan openapi.yaml
```

---

## Environment Variables

```bash
# Set Flask environment
export FLASK_ENV=development  # or production, testing
export FLASK_DEBUG=1

# Set port
export PORT=5000

# Run app
python backend/app.py
```

---

## Troubleshooting

### Issue: "ModuleNotFoundError: No module named 'flask'"
**Solution:** Ensure virtual environment is activated and dependencies installed
```bash
source venv/bin/activate
pip install -r backend/requirements.txt
```

### Issue: "Permission denied" when running cli.py
**Solution:** Make file executable
```bash
chmod +x backend/cli.py
python backend/cli.py scan spec.yaml
```

### Issue: Port 5000 already in use
**Solution:** Use different port
```bash
PORT=8000 python backend/app.py
```

---

## Next Steps

1. **Read the Full Documentation**
   - [Security Rules Reference](docs/SECURITY_RULES.md)
   - [REST API Reference](docs/API_REFERENCE.md)
   - [OpenAPI Best Practices](docs/OPENAPI_GUIDE.md)

2. **Try More Examples**
   - Scan the vulnerable API: `python backend/cli.py scan examples/vulnerable_api.yaml`
   - Scan the secure API: `python backend/cli.py scan examples/secure_api.yaml`

3. **Build Your Own**
   - Create your OpenAPI spec
   - Scan it with the tool
   - Fix issues and re-scan

4. **Contribute**
   - Add new security rules
   - Improve documentation
   - Report bugs and suggest features

---

## Support & Resources

- **Documentation:** See `docs/` folder
- **Examples:** See `examples/` folder
- **Tests:** See `tests/` folder
- **Issues:** GitHub Issues
- **Discussions:** GitHub Discussions

---

## What's Next?

### Phase 2: Dynamic Scanning (Coming Soon)
- Automated endpoint testing
- Runtime vulnerability detection
- Response payload analysis

### Phase 3: Integration (Planned)
- GitHub Actions integration
- Slack notifications
- JIRA integration

### Phase 4: Advanced Features (Roadmap)
- Custom rule engine
- Machine learning anomaly detection
- Compliance mapping (PCI-DSS, HIPAA, SOC2)

---

**Happy scanning! 🔐**
