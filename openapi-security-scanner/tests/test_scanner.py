"""
Unit tests for OpenAPI Security Scanner
"""
import pytest
import json
from openapi_validator import OpenAPIValidator
from security_rules import SecurityRulesEngine, SeverityLevel

class TestOpenAPIValidator:
    """Tests for OpenAPI validation"""
    
    def test_parse_json_spec(self):
        """Test parsing JSON OpenAPI spec"""
        json_spec = '{"openapi": "3.0.0", "info": {"title": "Test", "version": "1.0"}, "paths": {}}'
        spec, fmt, warnings = OpenAPIValidator.parse_spec(json_spec)
        
        assert fmt == 'json'
        assert spec['openapi'] == '3.0.0'
    
    def test_parse_yaml_spec(self):
        """Test parsing YAML OpenAPI spec"""
        yaml_spec = """
openapi: 3.0.0
info:
  title: Test API
  version: 1.0.0
paths: {}
"""
        spec, fmt, warnings = OpenAPIValidator.parse_spec(yaml_spec)
        
        assert fmt == 'yaml'
        assert spec['info']['title'] == 'Test API'
    
    def test_invalid_spec_format(self):
        """Test parsing invalid spec"""
        invalid_spec = "{ invalid json"
        
        with pytest.raises(ValueError):
            OpenAPIValidator.parse_spec(invalid_spec)
    
    def test_spec_summary(self):
        """Test generating spec summary"""
        spec = {
            'openapi': '3.0.0',
            'info': {'title': 'Test', 'version': '1.0'},
            'paths': {
                '/users': {
                    'get': {'responses': {'200': {'description': 'OK'}}},
                    'post': {'responses': {'201': {'description': 'Created'}}}
                }
            }
        }
        
        summary = OpenAPIValidator.get_spec_summary(spec)
        
        assert summary['title'] == 'Test'
        assert summary['version'] == '1.0'
        assert summary['total_endpoints'] == 2

class TestSecurityRulesEngine:
    """Tests for security rules"""
    
    def test_missing_authentication(self):
        """Test detection of missing authentication"""
        spec = {
            'openapi': '3.0.0',
            'info': {'title': 'Test', 'version': '1.0'},
            'paths': {
                '/public': {
                    'get': {'responses': {'200': {'description': 'OK'}}}
                }
            }
        }
        
        engine = SecurityRulesEngine()
        issues = engine.check_authentication(spec)
        
        assert len(issues) > 0
        assert any(i.rule_id == 'AUTH_001' for i in issues)
    
    def test_https_enforcement(self):
        """Test HTTPS server requirement"""
        spec = {
            'openapi': '3.0.0',
            'info': {'title': 'Test', 'version': '1.0'},
            'paths': {},
            'servers': [{'url': 'http://api.example.com'}]
        }
        
        engine = SecurityRulesEngine()
        issues = engine.check_authentication(spec)
        
        assert any(i.rule_id == 'EXPOSURE_002' for i in issues)
    
    def test_input_validation_check(self):
        """Test input validation detection"""
        spec = {
            'openapi': '3.0.0',
            'info': {'title': 'Test', 'version': '1.0'},
            'paths': {
                '/users': {
                    'post': {
                        'requestBody': {
                            'content': {
                                'application/json': {}
                            }
                        },
                        'responses': {'201': {'description': 'Created'}}
                    }
                }
            }
        }
        
        engine = SecurityRulesEngine()
        issues = engine.check_input_validation(spec)
        
        assert len(issues) > 0
    
    def test_bola_detection(self):
        """Test BOLA vulnerability detection"""
        spec = {
            'openapi': '3.0.0',
            'info': {'title': 'Test', 'version': '1.0'},
            'paths': {
                '/users/{id}': {
                    'get': {
                        'parameters': [
                            {'name': 'id', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}
                        ],
                        'responses': {'200': {'description': 'OK'}}
                    }
                }
            }
        }
        
        engine = SecurityRulesEngine()
        issues = engine.check_authorization(spec)
        
        # Should detect authorization issues
        critical_issues = [i for i in issues if i.severity == SeverityLevel.CRITICAL]
        assert len(critical_issues) > 0

class TestFullScan:
    """Integration tests for complete scan"""
    
    def test_full_scan_vulnerable_spec(self):
        """Test scanning a vulnerable spec"""
        vulnerable_spec = {
            'openapi': '3.0.0',
            'info': {'title': 'Vulnerable API', 'version': '1.0'},
            'paths': {
                '/admin': {
                    'get': {
                        'responses': {
                            '200': {
                                'description': 'Admin data',
                                'content': {
                                    'application/json': {
                                        'schema': {
                                            'type': 'object',
                                            'properties': {
                                                'password': {'type': 'string'},
                                                'api_key': {'type': 'string'}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            'servers': [{'url': 'http://localhost:8000'}]
        }
        
        engine = SecurityRulesEngine()
        issues = engine.scan(vulnerable_spec)
        
        # Should find multiple issues
        assert len(issues) > 0
        
        # Should include severity levels
        severities = [i.severity for i in issues]
        assert SeverityLevel.CRITICAL in severities or SeverityLevel.HIGH in severities

if __name__ == '__main__':
    pytest.main([__file__, '-v'])
