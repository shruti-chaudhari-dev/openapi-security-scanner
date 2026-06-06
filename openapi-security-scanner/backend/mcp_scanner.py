"""
MCP (Model Context Protocol) Server Security Scanner
Scans MCP server configurations for security vulnerabilities
"""
from typing import Dict, Any, List
from dataclasses import dataclass
from enum import Enum

class MCPSeverityLevel(Enum):
    """MCP security issue severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

@dataclass
class MCPSecurityIssue:
    """Represents an MCP security vulnerability"""
    rule_id: str
    severity: MCPSeverityLevel
    title: str
    description: str
    affected_component: str  # resource, method, auth, etc.
    recommendation: str
    risk_level: str
    
    def to_dict(self):
        return {
            'rule_id': self.rule_id,
            'severity': self.severity.value,
            'title': self.title,
            'description': self.description,
            'affected_component': self.affected_component,
            'recommendation': self.recommendation,
            'risk_level': self.risk_level
        }

class MCPSecurityRulesEngine:
    """MCP-specific security rules"""
    
    RULES = {
        'MCP_AUTH_001': {
            'title': 'Missing Authentication',
            'description': 'MCP server does not require authentication',
            'severity': MCPSeverityLevel.CRITICAL,
            'category': 'Authentication'
        },
        'MCP_AUTH_002': {
            'title': 'Weak Authentication',
            'description': 'MCP server uses weak or deprecated authentication',
            'severity': MCPSeverityLevel.HIGH,
            'category': 'Authentication'
        },
        'MCP_RESOURCE_001': {
            'title': 'Unrestricted Resource Access',
            'description': 'MCP resources lack proper access controls',
            'severity': MCPSeverityLevel.CRITICAL,
            'category': 'Authorization'
        },
        'MCP_RESOURCE_002': {
            'title': 'Missing Resource Rate Limiting',
            'description': 'MCP resources not protected by rate limiting',
            'severity': MCPSeverityLevel.HIGH,
            'category': 'Rate Limiting'
        },
        'MCP_TOOL_001': {
            'title': 'Dangerous Tool Operations',
            'description': 'MCP tool allows risky operations without safeguards',
            'severity': MCPSeverityLevel.HIGH,
            'category': 'Tool Safety'
        },
        'MCP_SAMPLING_001': {
            'title': 'Unfiltered Log Sampling',
            'description': 'MCP sampling config exposes sensitive data',
            'severity': MCPSeverityLevel.MEDIUM,
            'category': 'Data Exposure'
        },
        'MCP_PROM_001': {
            'title': 'Prometheus Endpoint Exposed',
            'description': 'MCP prometheus metrics endpoint publicly accessible',
            'severity': MCPSeverityLevel.MEDIUM,
            'category': 'Monitoring'
        },
        'MCP_ENV_001': {
            'title': 'Sensitive Environment Variables',
            'description': 'MCP configuration exposes sensitive env vars',
            'severity': MCPSeverityLevel.HIGH,
            'category': 'Secrets Management'
        }
    }
    
    def __init__(self):
        self.issues: List[MCPSecurityIssue] = []
    
    def check_authentication(self, mcp_config: Dict[str, Any]) -> List[MCPSecurityIssue]:
        """Check MCP authentication configuration"""
        issues = []
        
        auth_config = mcp_config.get('authentication', {})
        
        if not auth_config:
            issues.append(MCPSecurityIssue(
                rule_id='MCP_AUTH_001',
                severity=MCPSeverityLevel.CRITICAL,
                title=self.RULES['MCP_AUTH_001']['title'],
                description='No authentication configuration found in MCP server',
                affected_component='authentication',
                recommendation='Enable authentication (e.g., API keys, OAuth2, or mTLS)',
                risk_level='Server is open to unauthorized access'
            ))
        else:
            auth_type = auth_config.get('type', '')
            
            if auth_type == 'none':
                issues.append(MCPSecurityIssue(
                    rule_id='MCP_AUTH_001',
                    severity=MCPSeverityLevel.CRITICAL,
                    title=self.RULES['MCP_AUTH_001']['title'],
                    description='Authentication is explicitly disabled',
                    affected_component='authentication',
                    recommendation='Remove "none" auth type and implement proper authentication',
                    risk_level='Complete unauthorized access'
                ))
            
            if auth_type in ['basic', 'bearer']:
                issues.append(MCPSecurityIssue(
                    rule_id='MCP_AUTH_002',
                    severity=MCPSeverityLevel.HIGH,
                    title=self.RULES['MCP_AUTH_002']['title'],
                    description=f'Using weak authentication: {auth_type}',
                    affected_component='authentication',
                    recommendation='Migrate to OAuth2, mTLS, or API keys with rotation',
                    risk_level='Credentials can be easily compromised'
                ))
        
        return issues
    
    def check_resources(self, mcp_config: Dict[str, Any]) -> List[MCPSecurityIssue]:
        """Check MCP resource access controls"""
        issues = []
        
        resources = mcp_config.get('resources', [])
        
        for resource in resources:
            resource_name = resource.get('name', 'unknown')
            
            # Check access controls
            if not resource.get('access_control'):
                issues.append(MCPSecurityIssue(
                    rule_id='MCP_RESOURCE_001',
                    severity=MCPSeverityLevel.CRITICAL,
                    title=self.RULES['MCP_RESOURCE_001']['title'],
                    description=f'Resource "{resource_name}" has no access control',
                    affected_component='resources',
                    recommendation='Add role-based access control (RBAC) to resource',
                    risk_level='Unrestricted access to critical resource'
                ))
            
            # Check rate limiting
            if not resource.get('rate_limit'):
                issues.append(MCPSecurityIssue(
                    rule_id='MCP_RESOURCE_002',
                    severity=MCPSeverityLevel.HIGH,
                    title=self.RULES['MCP_RESOURCE_002']['title'],
                    description=f'Resource "{resource_name}" lacks rate limiting',
                    affected_component='resources',
                    recommendation='Add rate limiting (e.g., 100 requests/minute)',
                    risk_level='Vulnerable to DoS attacks'
                ))
        
        return issues
    
    def check_tools(self, mcp_config: Dict[str, Any]) -> List[MCPSecurityIssue]:
        """Check MCP tool safety configurations"""
        issues = []
        
        tools = mcp_config.get('tools', [])
        
        for tool in tools:
            tool_name = tool.get('name', 'unknown')
            operations = tool.get('operations', [])
            
            # Check for dangerous operations
            dangerous_ops = ['delete_all', 'drop_database', 'execute_code', 'system_command']
            
            for op in operations:
                if op in dangerous_ops:
                    if not tool.get('requires_confirmation'):
                        issues.append(MCPSecurityIssue(
                            rule_id='MCP_TOOL_001',
                            severity=MCPSeverityLevel.HIGH,
                            title=self.RULES['MCP_TOOL_001']['title'],
                            description=f'Tool "{tool_name}" allows dangerous operation "{op}" without confirmation',
                            affected_component='tools',
                            recommendation='Add confirmation requirement and audit logging for dangerous operations',
                            risk_level='Accidental or intentional data destruction possible'
                        ))
        
        return issues
    
    def check_monitoring(self, mcp_config: Dict[str, Any]) -> List[MCPSecurityIssue]:
        """Check monitoring and telemetry configurations"""
        issues = []
        
        # Check sampling config
        sampling = mcp_config.get('sampling', {})
        if sampling.get('sample_all_requests'):
            if not sampling.get('filter_sensitive_data'):
                issues.append(MCPSecurityIssue(
                    rule_id='MCP_SAMPLING_001',
                    severity=MCPSeverityLevel.MEDIUM,
                    title=self.RULES['MCP_SAMPLING_001']['title'],
                    description='Request sampling enabled without sensitive data filtering',
                    affected_component='monitoring',
                    recommendation='Enable sensitive data filtering in sampling config',
                    risk_level='Sensitive data (passwords, tokens) may appear in logs'
                ))
        
        # Check prometheus exposure
        prometheus = mcp_config.get('prometheus', {})
        if prometheus.get('enabled') and not prometheus.get('requires_auth'):
            issues.append(MCPSecurityIssue(
                rule_id='MCP_PROM_001',
                severity=MCPSeverityLevel.MEDIUM,
                title=self.RULES['MCP_PROM_001']['title'],
                description='Prometheus metrics endpoint accessible without authentication',
                affected_component='monitoring',
                recommendation='Add authentication to prometheus endpoint or restrict to internal network',
                risk_level='Information disclosure: internal metrics exposed'
            ))
        
        return issues
    
    def check_secrets(self, mcp_config: Dict[str, Any]) -> List[MCPSecurityIssue]:
        """Check secrets management"""
        issues = []
        
        env_vars = mcp_config.get('environment', {})
        sensitive_keys = ['password', 'secret', 'token', 'key', 'apikey', 'api_key']
        
        for key in env_vars.keys():
            if any(sensitive in key.lower() for sensitive in sensitive_keys):
                if mcp_config.get('expose_config'):
                    issues.append(MCPSecurityIssue(
                        rule_id='MCP_ENV_001',
                        severity=MCPSeverityLevel.HIGH,
                        title=self.RULES['MCP_ENV_001']['title'],
                        description=f'Sensitive variable "{key}" may be exposed in config',
                        affected_component='secrets',
                        recommendation='Use secret management (e.g., Vault, AWS Secrets Manager) instead of env vars',
                        risk_level='Secrets hardcoded or exposed in configuration'
                    ))
        
        return issues
    
    def scan(self, mcp_config: Dict[str, Any]) -> List[MCPSecurityIssue]:
        """Execute all MCP security checks"""
        all_issues = []
        
        all_issues.extend(self.check_authentication(mcp_config))
        all_issues.extend(self.check_resources(mcp_config))
        all_issues.extend(self.check_tools(mcp_config))
        all_issues.extend(self.check_monitoring(mcp_config))
        all_issues.extend(self.check_secrets(mcp_config))
        
        # Sort by severity
        severity_order = {
            MCPSeverityLevel.CRITICAL: 0,
            MCPSeverityLevel.HIGH: 1,
            MCPSeverityLevel.MEDIUM: 2,
            MCPSeverityLevel.LOW: 3,
            MCPSeverityLevel.INFO: 4
        }
        all_issues.sort(key=lambda x: severity_order.get(x.severity, 5))
        
        self.issues = all_issues
        return all_issues
