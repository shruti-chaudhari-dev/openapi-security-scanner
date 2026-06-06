# Contributing to OpenAPI Security Scanner

Thank you for considering contributing to this project! Contributions are welcome and greatly appreciated.

## How Can I Contribute?

### 1. Report Bugs

If you find a bug, please create an issue with:
- **Title:** Clear, descriptive title
- **Description:** What happened and what you expected
- **Steps to reproduce:** How to trigger the bug
- **Screenshots:** If applicable

Example:
```
Title: Scanner crashes on OpenAPI 3.1 specs

Description:
The scanner throws an error when parsing OpenAPI 3.1 specifications.

Steps to reproduce:
1. Create OpenAPI 3.1 spec
2. Run: python cli.py scan spec.yaml
3. Error appears

Expected behavior:
Scanner should handle 3.1 specs gracefully
```

### 2. Suggest Enhancements

Have an idea for improvement? Create an issue with:
- **Title:** Feature or enhancement name
- **Description:** What and why
- **Example use case:** How it helps

### 3. Submit Code Changes

#### Before You Start
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature-name`
3. Set up development environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r backend/requirements.txt
   ```

#### Code Guidelines

- **Python Style:** Follow PEP 8
  ```bash
  # Check code style
  pip install flake8
  flake8 backend/
  ```

- **Type Hints:** Add type annotations where possible
  ```python
  def scan_spec(spec: Dict[str, Any]) -> List[SecurityIssue]:
      """Scan specification and return issues."""
  ```

- **Docstrings:** Include docstrings for functions and classes
  ```python
  def check_authentication(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
      """
      Check OWASP API1: Authentication and security definitions
      
      Args:
          spec: OpenAPI specification dictionary
          
      Returns:
          List of security issues found
      """
  ```

- **Comments:** Add comments for complex logic
  ```python
  # Check for resource-based endpoints with ID parameters
  has_id_param = any('{id}' in path_name for segment in path_name.split('/'))
  ```

#### Testing

Add tests for new features:

```python
def test_new_feature():
    """Test description"""
    # Arrange
    input_data = {...}
    
    # Act
    result = function_under_test(input_data)
    
    # Assert
    assert result == expected_output
```

Run tests before submitting:
```bash
pytest tests/test_scanner.py -v
```

#### Committing

Write clear commit messages:
```
git commit -m "Add feature: Check for deprecated security schemes"
```

Not:
```
git commit -m "fix stuff"
```

### 4. Improve Documentation

- Fix typos
- Add examples
- Clarify confusing sections
- Add missing documentation

---

## Development Workflow

### 1. Create Feature Branch
```bash
git checkout -b feature/add-new-rule
```

### 2. Make Changes
- Edit files
- Add tests
- Update documentation

### 3. Run Tests
```bash
cd backend
pytest tests/test_scanner.py -v
```

### 4. Test Manually
```bash
python backend/cli.py scan examples/vulnerable_api.yaml
```

### 5. Commit Changes
```bash
git add .
git commit -m "Add new security rule for deprecated APIs"
```

### 6. Push and Create Pull Request
```bash
git push origin feature/add-new-rule
```

Then create a Pull Request on GitHub.

---

## Pull Request Guidelines

When submitting a Pull Request:

1. **Title:** Clear, descriptive title
2. **Description:** What and why
3. **Related Issues:** Reference any related issues: `Fixes #123`
4. **Tests:** Include tests for changes
5. **Documentation:** Update docs if needed
6. **Screenshots:** Include if UI-related

Example PR description:
```markdown
## Description
Adds detection for deprecated OAuth 1.0 security schemes.

## Changes
- Added new rule: DEPRECATED_001
- Checks for OAuth 1.0 in securitySchemes
- Recommends upgrade to OAuth 2.0

## Related Issues
Fixes #45

## Testing
- Added unit tests in test_scanner.py
- Tested with vulnerable_api.yaml
- All existing tests pass

## Checklist
- [x] Tests added/updated
- [x] Documentation updated
- [x] Code follows style guidelines
- [x] No breaking changes
```

---

## Adding a New Security Rule

### Step 1: Define the Rule

Edit `backend/security_rules.py`:

```python
RULES = {
    'YOUR_ID': {
        'title': 'Rule Title',
        'description': 'What it checks',
        'severity': SeverityLevel.HIGH,
        'category': 'OWASP APIx'
    }
}
```

### Step 2: Implement the Check

Add a method to `SecurityRulesEngine`:

```python
def check_your_rule(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
    """Check for the specific security issue"""
    issues = []
    
    # Your logic here
    if problem_detected:
        issues.append(SecurityIssue(
            rule_id='YOUR_ID',
            severity=SeverityLevel.HIGH,
            title=self.RULES['YOUR_ID']['title'],
            description='Detailed problem description',
            path='$.path.to.problem',
            recommendation='How to fix it',
            affected_endpoints=['GET /example']
        ))
    
    return issues
```

### Step 3: Add to Scan Method

In the `scan()` method:

```python
def scan(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
    all_issues = []
    
    # ... existing checks ...
    all_issues.extend(self.check_your_rule(spec))
    
    return all_issues
```

### Step 4: Write Tests

In `tests/test_scanner.py`:

```python
def test_your_rule():
    """Test your new rule"""
    spec = {
        # Create test spec with the issue
    }
    
    engine = SecurityRulesEngine()
    issues = engine.check_your_rule(spec)
    
    assert len(issues) > 0
    assert issues[0].rule_id == 'YOUR_ID'
```

### Step 5: Document

Update `docs/SECURITY_RULES.md` with:
- Rule description
- When it triggers
- Why it matters
- How to fix it

### Step 6: Test

```bash
pytest tests/test_scanner.py::test_your_rule -v
python backend/cli.py scan examples/vulnerable_api.yaml
```

---

## Code of Conduct

- Be respectful and inclusive
- Welcome diverse perspectives
- Report harassment or inappropriate behavior
- Collaborate constructively

---

## Questions?

- Open an issue for questions
- Check existing issues and discussions
- Review documentation

---

## Recognition

Contributors will be recognized in:
- README.md
- Release notes
- Commit history

---

**Thank you for contributing! 🙏**
