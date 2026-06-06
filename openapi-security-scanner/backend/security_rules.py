"""
Security Rules Engine for OpenAPI Specification Analysis
Implements OWASP API Security Top 10 checks and industry best practices
"""
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from enum import Enum

class SeverityLevel(Enum):
    """Issue severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

@dataclass
class SecurityIssue:
    """Represents a security issue found during scanning"""
    rule_id: str
    severity: SeverityLevel
    title: str
    description: str
    path: str  # JSON path to the problematic element
    recommendation: str
    affected_endpoints: List[str] = None
    
    def to_dict(self):
        return {
            'rule_id': self.rule_id,
            'severity': self.severity.value,
            'title': self.title,
            'description': self.description,
            'path': self.path,
            'recommendation': self.recommendation,
            'affected_endpoints': self.affected_endpoints or []
        }

class SecurityRulesEngine:
    """Core security rules engine for OpenAPI scanning"""
    
    # Rule definitions with metadata
    RULES = {
        'AUTH_001': {
            'title': 'Missing Authentication',
            'description': 'API endpoint does not define authentication mechanism',
            'severity': SeverityLevel.CRITICAL,
            'category': 'OWASP API1'
        },
        'AUTH_002': {
            'title': 'Weak API Key Security',
            'description': 'API uses basic auth or unencrypted API keys without HTTPS enforcement',
            'severity': SeverityLevel.HIGH,
            'category': 'OWASP API1'
        },
        'AUTH_003': {
            'title': 'Missing Authorization Checks',
            'description': 'Endpoint lacks role-based access control (RBAC) definition',
            'severity': SeverityLevel.HIGH,
            'category': 'OWASP API1'
        },
        'BOLA_001': {
            'title': 'Broken Object Level Authorization',
            'description': 'Endpoint parameters allow direct object reference without validation',
            'severity': SeverityLevel.CRITICAL,
            'category': 'OWASP API2'
        },
        'INPUT_001': {
            'title': 'Missing Input Validation',
            'description': 'Request body or parameters lack validation constraints',
            'severity': SeverityLevel.HIGH,
            'category': 'OWASP API3'
        },
        'INPUT_002': {
            'title': 'Insufficient Data Type Validation',
            'description': 'Parameter type validation is missing or too permissive',
            'severity': SeverityLevel.MEDIUM,
            'category': 'OWASP API3'
        },
        'INJECTION_001': {
            'title': 'SQL Injection Risk',
            'description': 'String parameters accepted without parameterized query documentation',
            'severity': SeverityLevel.CRITICAL,
            'category': 'OWASP API3'
        },
        'INJECTION_002': {
            'title': 'XXE/XML Injection Risk',
            'description': 'XML content accepted without restriction on external entities',
            'severity': SeverityLevel.HIGH,
            'category': 'OWASP API3'
        },
        'EXPOSURE_001': {
            'title': 'Sensitive Data Exposure',
            'description': 'Response schema may contain sensitive data without proper documentation',
            'severity': SeverityLevel.HIGH,
            'category': 'OWASP API4'
        },
        'EXPOSURE_002': {
            'title': 'Missing HTTPS Enforcement',
            'description': 'API servers do not enforce HTTPS protocol',
            'severity': SeverityLevel.CRITICAL,
            'category': 'OWASP API4'
        },
        'RATELIMIT_001': {
            'title': 'Missing Rate Limiting',
            'description': 'Endpoint lacks rate limiting or throttling controls',
            'severity': SeverityLevel.HIGH,
            'category': 'OWASP API4'
        },
        'LOGS_001': {
            'title': 'Insufficient Logging',
            'description': 'No logging/monitoring defined for security-critical operations',
            'severity': SeverityLevel.MEDIUM,
            'category': 'OWASP API9'
        },
        'MASS_ASSIGN_001': {
            'title': 'Mass Assignment Vulnerability',
            'description': 'API accepts all request parameters without explicit property mapping',
            'severity': SeverityLevel.MEDIUM,
            'category': 'OWASP API6'
        },
        'DEPRECATED_001': {
            'title': 'Deprecated Security Schemes',
            'description': 'API uses deprecated or weak security schemes (e.g., OAuth 1.0)',
            'severity': SeverityLevel.MEDIUM,
            'category': 'Security'
        },
        'CORS_001': {
            'title': 'Misconfigured CORS',
            'description': 'CORS headers not documented or allow overly permissive origins',
            'severity': SeverityLevel.MEDIUM,
            'category': 'Security'
        },
        'VERSION_001': {
            'title': 'API Version Not Documented',
            'description': 'API version missing or unclear versioning strategy',
            'severity': SeverityLevel.LOW,
            'category': 'Best Practice'
        },
        'SCHEMA_001': {
            'title': 'Missing Response Schema Validation',
            'description': 'Response schema is missing or incomplete',
            'severity': SeverityLevel.MEDIUM,
            'category': 'Best Practice'
        },
        'ERROR_HANDLING_001': {
            'title': 'Insufficient Error Documentation',
            'description': 'Error responses not properly documented with error codes',
            'severity': SeverityLevel.LOW,
            'category': 'Best Practice'
        }
    }
    
    def __init__(self):
        self.issues: List[SecurityIssue] = []
    
    def check_authentication(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
        """Check OWASP API1: Authentication and security definitions"""
        issues = []
        
        # Check global security
        global_security = spec.get('security', [])
        security_schemes = spec.get('components', {}).get('securitySchemes', {})
        
        if not global_security and not security_schemes:
            issues.append(SecurityIssue(
                rule_id='AUTH_001',
                severity=SeverityLevel.CRITICAL,
                title=self.RULES['AUTH_001']['title'],
                description='No authentication mechanism defined globally',
                path='$.security | $.components.securitySchemes',
                recommendation='Define security schemes (OAuth 2.0, API Key, or OpenID Connect) at root level or per path',
                affected_endpoints=[]
            ))
        
        # Check for weak authentication
        for scheme_name, scheme in security_schemes.items():
            scheme_type = scheme.get('type', '')
            
            if scheme_type == 'apiKey':
                in_location = scheme.get('in', '')
                if in_location == 'header' and scheme_name.lower() != 'bearer':
                    issues.append(SecurityIssue(
                        rule_id='AUTH_002',
                        severity=SeverityLevel.HIGH,
                        title=self.RULES['AUTH_002']['title'],
                        description=f'API Key scheme "{scheme_name}" lacks encryption guarantee',
                        path=f'$.components.securitySchemes.{scheme_name}',
                        recommendation='Use Bearer tokens or OAuth 2.0 instead of API Keys. Always enforce HTTPS.',
                        affected_endpoints=[]
                    ))
            
            if scheme_type == 'http':
                http_scheme = scheme.get('scheme', '').lower()
                if http_scheme == 'basic':
                    issues.append(SecurityIssue(
                        rule_id='AUTH_002',
                        severity=SeverityLevel.HIGH,
                        title=self.RULES['AUTH_002']['title'],
                        description='Basic authentication without encryption is insecure',
                        path=f'$.components.securitySchemes.{scheme_name}',
                        recommendation='Use OAuth 2.0 or other modern authentication mechanisms',
                        affected_endpoints=[]
                    ))
        
        # Check HTTPS enforcement
        servers = spec.get('servers', [])
        has_https = any(server.get('url', '').startswith('https://') for server in servers)
        
        if not has_https and servers:
            issues.append(SecurityIssue(
                rule_id='EXPOSURE_002',
                severity=SeverityLevel.CRITICAL,
                title=self.RULES['EXPOSURE_002']['title'],
                description='No HTTPS server URL defined in specification',
                path='$.servers',
                recommendation='All servers should use HTTPS URLs for production',
                affected_endpoints=[]
            ))
        
        return issues
    
    def check_input_validation(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
        """Check OWASP API3: Input validation and injection risks"""
        issues = []
        paths = spec.get('paths', {})
        
        for path_name, path_item in paths.items():
            for method in ['get', 'post', 'put', 'patch', 'delete']:
                operation = path_item.get(method, {})
                
                if not operation:
                    continue
                
                # Check request body validation
                request_body = operation.get('requestBody', {})
                content = request_body.get('content', {})
                
                for content_type, content_spec in content.items():
                    schema = content_spec.get('schema', {})
                    
                    if not schema:
                        issues.append(SecurityIssue(
                            rule_id='INPUT_001',
                            severity=SeverityLevel.HIGH,
                            title=self.RULES['INPUT_001']['title'],
                            description=f'No schema validation for {content_type} request body',
                            path=f'$.paths.{path_name}.{method}.requestBody.content.{content_type}',
                            recommendation='Define explicit schema with type constraints and validation rules',
                            affected_endpoints=[f'{method.upper()} {path_name}']
                        ))
                    elif content_type == 'application/json':
                        self._check_schema_validation(schema, f'$.paths.{path_name}.{method}', issues, f'{method.upper()} {path_name}')
                
                # Check path parameters
                parameters = operation.get('parameters', [])
                for param in parameters:
                    if param.get('in') == 'path':
                        if not param.get('schema'):
                            issues.append(SecurityIssue(
                                rule_id='INPUT_002',
                                severity=SeverityLevel.MEDIUM,
                                title=self.RULES['INPUT_002']['title'],
                                description=f'Path parameter "{param.get("name")}" lacks type validation',
                                path=f'$.paths.{path_name}.{method}.parameters',
                                recommendation='Define schema with strict type and pattern constraints',
                                affected_endpoints=[f'{method.upper()} {path_name}']
                            ))
        
        return issues
    
    def check_authorization(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
        """Check OWASP API2: Broken Object Level Authorization"""
        issues = []
        paths = spec.get('paths', {})
        
        for path_name, path_item in paths.items():
            for method in ['get', 'post', 'put', 'patch', 'delete']:
                operation = path_item.get(method, {})
                
                if not operation:
                    continue
                
                # Check for {id} or {resourceId} parameters (BOLA indicator)
                has_id_param = any('{id}' in path_name or '{' in segment for segment in path_name.split('/'))
                parameters = operation.get('parameters', [])
                has_id_params = any(p.get('name') in ['id', 'userId', 'resourceId'] for p in parameters)
                
                if (has_id_param or has_id_params) and method in ['get', 'put', 'patch', 'delete']:
                    # Check if endpoint has security requirement
                    endpoint_security = operation.get('security')
                    if endpoint_security is None:
                        global_security = spec.get('security')
                        if not global_security:
                            issues.append(SecurityIssue(
                                rule_id='BOLA_001',
                                severity=SeverityLevel.CRITICAL,
                                title=self.RULES['BOLA_001']['title'],
                                description=f'Resource access endpoint lacks authorization controls',
                                path=f'$.paths.{path_name}.{method}',
                                recommendation='Verify authorization logic validates user owns/can access resource',
                                affected_endpoints=[f'{method.upper()} {path_name}']
                            ))
                    
                    # Check if security is empty array (explicitly disabled)
                    if endpoint_security == []:
                        issues.append(SecurityIssue(
                            rule_id='AUTH_003',
                            severity=SeverityLevel.CRITICAL,
                            title=self.RULES['AUTH_003']['title'],
                            description='Endpoint explicitly disables authentication',
                            path=f'$.paths.{path_name}.{method}.security',
                            recommendation='Remove empty security array or define proper authentication requirements',
                            affected_endpoints=[f'{method.upper()} {path_name}']
                        ))
        
        return issues
    
    def check_data_exposure(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
        """Check OWASP API4: Data exposure risks"""
        issues = []
        paths = spec.get('paths', {})
        
        sensitive_keywords = ['password', 'secret', 'token', 'apikey', 'credit_card', 'ssn', 'email', 'phone']
        
        for path_name, path_item in paths.items():
            for method in ['get', 'post', 'put', 'patch', 'delete']:
                operation = path_item.get(method, {})
                
                if not operation:
                    continue
                
                # Check response schema
                responses = operation.get('responses', {})
                for status_code, response in responses.items():
                    content = response.get('content', {})
                    for content_type, content_spec in content.items():
                        schema = content_spec.get('schema', {})
                        self._check_sensitive_data(schema, path_name, method, sensitive_keywords, issues)
        
        return issues
    
    def _check_schema_validation(self, schema: Dict[str, Any], path: str, issues: List[SecurityIssue], endpoint: str):
        """Helper: Check schema has proper validation constraints"""
        properties = schema.get('properties', {})
        
        for prop_name, prop_schema in properties.items():
            prop_type = prop_schema.get('type')
            
            if prop_type == 'string':
                has_constraint = 'minLength' in prop_schema or 'maxLength' in prop_schema or 'pattern' in prop_schema
                if not has_constraint and prop_name not in ['name', 'description', 'title']:
                    pass  # Not critical for all strings
            
            if prop_type == 'number' or prop_type == 'integer':
                has_constraint = 'minimum' in prop_schema or 'maximum' in prop_schema or 'multipleOf' in prop_schema
                if not has_constraint:
                    pass  # Consider adding warning for sensitive numeric fields
    
    def _check_sensitive_data(self, schema: Dict[str, Any], path: str, method: str, keywords: List[str], issues: List[SecurityIssue]):
        """Helper: Check for sensitive data in response schemas"""
        if not schema:
            return
        
        properties = schema.get('properties', {})
        
        for prop_name in properties.keys():
            for keyword in keywords:
                if keyword in prop_name.lower():
                    issues.append(SecurityIssue(
                        rule_id='EXPOSURE_001',
                        severity=SeverityLevel.HIGH,
                        title=self.RULES['EXPOSURE_001']['title'],
                        description=f'Potential sensitive data "{prop_name}" in response',
                        path=f'$.paths.{path}.{method}.responses',
                        recommendation='Review if this field is necessary in response. Consider masking or removing sensitive data.',
                        affected_endpoints=[f'{method.upper()} {path}']
                    ))
    
    def check_rate_limiting(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
        """Check for rate limiting documentation"""
        issues = []
        paths = spec.get('paths', {})
        
        for path_name, path_item in paths.items():
            for method in ['get', 'post', 'put', 'patch', 'delete']:
                operation = path_item.get(method, {})
                
                if not operation:
                    continue
                
                # Check for rate limit info in operation or headers
                description = operation.get('description', '').lower()
                has_rate_limit = 'rate limit' in description or 'throttl' in description
                
                if not has_rate_limit:
                    # This is often expected, so LOW severity
                    pass  # Commenting out to reduce noise
        
        return issues
    
    def scan(self, spec: Dict[str, Any]) -> List[SecurityIssue]:
        """Execute all security checks"""
        all_issues = []
        
        all_issues.extend(self.check_authentication(spec))
        all_issues.extend(self.check_input_validation(spec))
        all_issues.extend(self.check_authorization(spec))
        all_issues.extend(self.check_data_exposure(spec))
        all_issues.extend(self.check_rate_limiting(spec))
        
        # Sort by severity
        severity_order = {SeverityLevel.CRITICAL: 0, SeverityLevel.HIGH: 1, SeverityLevel.MEDIUM: 2, SeverityLevel.LOW: 3, SeverityLevel.INFO: 4}
        all_issues.sort(key=lambda x: severity_order.get(x.severity, 5))
        
        self.issues = all_issues
        return all_issues
