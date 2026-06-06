"""
Flask REST API for OpenAPI Security Scanner
Provides endpoints for spec scanning and analysis
"""
from flask import Flask, request, jsonify
from flask_cors import CORS
from typing import Dict, Any
import os

from config import get_config
from openapi_validator import OpenAPIValidator
from security_rules import SecurityRulesEngine
from mcp_scanner import MCPSecurityRulesEngine
from llm_analyzer import LLMAnalyzer

app = Flask(__name__)
config = get_config()
app.config.from_object(config)
CORS(app)

# Initialize engines
validator = OpenAPIValidator()
security_engine = SecurityRulesEngine()
mcp_engine = MCPSecurityRulesEngine()
llm_analyzer = LLMAnalyzer()

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'OpenAPI Security Scanner',
        'version': '1.0.0'
    }), 200

@app.route('/api/scan', methods=['POST'])
def scan_spec():
    """
    Scan OpenAPI specification for security issues
    
    Request body:
    {
        "spec_input": "string (JSON/YAML or URL)",
        "spec_url": "optional direct URL"
    }
    """
    try:
        data = request.get_json() or {}
        spec_input = data.get('spec_input') or data.get('spec_url')
        
        if not spec_input:
            return jsonify({
                'error': 'Missing spec_input or spec_url',
                'message': 'Provide either raw spec (JSON/YAML) or a URL'
            }), 400
        
        # Parse specification
        spec_dict, spec_format, parse_warnings = validator.parse_spec(spec_input)
        
        # Validate specification
        is_valid, validation_errors, validation_warnings = validator.validate_spec(spec_dict)
        
        # Get spec summary
        spec_summary = validator.get_spec_summary(spec_dict)
        
        # Run security scan only if valid
        security_issues = []
        if is_valid:
            security_issues = security_engine.scan(spec_dict)
            security_issues = [issue.to_dict() for issue in security_issues]
        
        # Calculate statistics
        issue_stats = {
            'total': len(security_issues),
            'critical': sum(1 for i in security_issues if i['severity'] == 'CRITICAL'),
            'high': sum(1 for i in security_issues if i['severity'] == 'HIGH'),
            'medium': sum(1 for i in security_issues if i['severity'] == 'MEDIUM'),
            'low': sum(1 for i in security_issues if i['severity'] == 'LOW'),
            'info': sum(1 for i in security_issues if i['severity'] == 'INFO')
        }
        
        return jsonify({
            'success': True,
            'spec_summary': spec_summary,
            'spec_format': spec_format,
            'validation': {
                'is_valid': is_valid,
                'errors': validation_errors,
                'warnings': validation_warnings
            },
            'security_scan': {
                'issues': security_issues,
                'statistics': issue_stats
            },
            'parse_warnings': parse_warnings
        }), 200
    
    except ValueError as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 400
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Internal server error: {str(e)}'
        }), 500

@app.route('/api/validate', methods=['POST'])
def validate_only():
    """
    Validate OpenAPI specification without security scan
    """
    try:
        data = request.get_json() or {}
        spec_input = data.get('spec_input') or data.get('spec_url')
        
        if not spec_input:
            return jsonify({
                'error': 'Missing spec_input or spec_url'
            }), 400
        
        spec_dict, spec_format, parse_warnings = validator.parse_spec(spec_input)
        is_valid, validation_errors, validation_warnings = validator.validate_spec(spec_dict)
        spec_summary = validator.get_spec_summary(spec_dict)
        
        return jsonify({
            'success': True,
            'is_valid': is_valid,
            'spec_summary': spec_summary,
            'spec_format': spec_format,
            'errors': validation_errors,
            'warnings': validation_warnings,
            'parse_warnings': parse_warnings
        }), 200
    
    except ValueError as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/rules', methods=['GET'])
def get_rules():
    """Get all security rules"""
    return jsonify({
        'rules': security_engine.RULES,
        'total_rules': len(security_engine.RULES)
    }), 200

@app.route('/api/scan/mcp', methods=['POST'])
def scan_mcp():
    """
    Scan MCP (Model Context Protocol) server configuration
    
    Request body:
    {
        "mcp_config": {...mcp server configuration...}
    }
    """
    try:
        data = request.get_json() or {}
        mcp_config = data.get('mcp_config')
        
        if not mcp_config:
            return jsonify({
                'error': 'Missing mcp_config',
                'message': 'Provide MCP server configuration as mcp_config'
            }), 400
        
        # Run MCP security scan
        mcp_issues = mcp_engine.scan(mcp_config)
        mcp_issues_dict = [issue.to_dict() for issue in mcp_issues]
        
        # Calculate statistics
        issue_stats = {
            'total': len(mcp_issues),
            'critical': sum(1 for i in mcp_issues if i.severity.value == 'CRITICAL'),
            'high': sum(1 for i in mcp_issues if i.severity.value == 'HIGH'),
            'medium': sum(1 for i in mcp_issues if i.severity.value == 'MEDIUM'),
            'low': sum(1 for i in mcp_issues if i.severity.value == 'LOW'),
            'info': sum(1 for i in mcp_issues if i.severity.value == 'INFO')
        }
        
        return jsonify({
            'success': True,
            'scan_type': 'mcp',
            'security_scan': {
                'issues': mcp_issues_dict,
                'statistics': issue_stats
            }
        }), 200
    
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'MCP scan error: {str(e)}'
        }), 500

@app.route('/api/scan/with-llm', methods=['POST'])
def scan_with_llm():
    """
    Scan OpenAPI spec and enhance results with LLM analysis
    Uses Claude AI to provide intelligent explanations and fix recommendations
    
    Request body:
    {
        "spec_input": "string (JSON/YAML or URL)"
    }
    """
    try:
        data = request.get_json() or {}
        spec_input = data.get('spec_input') or data.get('spec_url')
        
        if not spec_input:
            return jsonify({
                'error': 'Missing spec_input or spec_url'
            }), 400
        
        # Parse and scan spec
        spec_dict, spec_format, _ = validator.parse_spec(spec_input)
        is_valid, validation_errors, _ = validator.validate_spec(spec_dict)
        spec_summary = validator.get_spec_summary(spec_dict)
        
        if is_valid:
            security_issues = security_engine.scan(spec_dict)
            security_issues = [issue.to_dict() for issue in security_issues]
        else:
            security_issues = []
        
        scan_results = {
            'spec_summary': spec_summary,
            'validation': {'is_valid': is_valid, 'errors': validation_errors},
            'security_scan': {'issues': security_issues}
        }
        
        # Enhance with LLM analysis
        enhanced_results = llm_analyzer.analyze_with_llm(scan_results)
        
        return jsonify({
            'success': True,
            'results': enhanced_results
        }), 200
    
    except ValueError as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': f'LLM analysis error: {str(e)}'}), 500

@app.errorhandler(404)
def not_found(error):
    return jsonify({
        'error': 'Endpoint not found',
        'message': 'Check API documentation'
    }), 404

@app.errorhandler(500)
def server_error(error):
    return jsonify({
        'error': 'Internal server error',
        'message': str(error)
    }), 500

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    debug = os.getenv('FLASK_ENV') == 'development'
    app.run(host='0.0.0.0', port=port, debug=debug)
