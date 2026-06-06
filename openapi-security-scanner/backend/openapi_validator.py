"""
OpenAPI Specification Validator and Parser
Handles validation, parsing, and normalization of OpenAPI specifications
"""
import json
import yaml
from typing import Dict, Any, Tuple, List
from openapi_spec_validator import validate_spec
from openapi_spec_validator.exceptions import OpenAPISpecValidatorError
import requests

class OpenAPIValidator:
    """Validates and parses OpenAPI specifications"""
    
    SUPPORTED_VERSIONS = ['3.0.0', '3.0.1', '3.0.2', '3.0.3', '3.1.0']
    MAX_SPEC_SIZE = 5 * 1024 * 1024  # 5MB
    
    @staticmethod
    def parse_spec(spec_input: str) -> Tuple[Dict[str, Any], str, List[str]]:
        """
        Parse OpenAPI spec from string (JSON/YAML) or URL
        
        Args:
            spec_input: JSON/YAML string or URL
            
        Returns:
            Tuple: (parsed_spec, format, validation_warnings)
        """
        warnings = []
        spec_dict = None
        spec_format = 'unknown'
        
        try:
            # Try as URL first
            if spec_input.startswith('http://') or spec_input.startswith('https://'):
                spec_dict, spec_format = OpenAPIValidator._load_from_url(spec_input)
            else:
                # Try JSON
                try:
                    spec_dict = json.loads(spec_input)
                    spec_format = 'json'
                except json.JSONDecodeError:
                    # Try YAML
                    try:
                        spec_dict = yaml.safe_load(spec_input)
                        spec_format = 'yaml'
                    except yaml.YAMLError as e:
                        raise ValueError(f'Failed to parse as JSON or YAML: {str(e)}')
            
            if spec_dict is None:
                raise ValueError('Spec is empty')
            
            return spec_dict, spec_format, warnings
        
        except Exception as e:
            raise ValueError(f'Error parsing specification: {str(e)}')
    
    @staticmethod
    def _load_from_url(url: str) -> Tuple[Dict[str, Any], str]:
        """Load OpenAPI spec from URL"""
        try:
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            
            content = response.text
            content_type = response.headers.get('content-type', '')
            
            # Detect format
            if 'yaml' in content_type:
                spec = yaml.safe_load(content)
                return spec, 'yaml'
            else:
                spec = json.loads(content)
                return spec, 'json'
        
        except requests.RequestException as e:
            raise ValueError(f'Failed to fetch from URL: {str(e)}')
        except (json.JSONDecodeError, yaml.YAMLError) as e:
            raise ValueError(f'Failed to parse remote spec: {str(e)}')
    
    @staticmethod
    def validate_spec(spec: Dict[str, Any]) -> Tuple[bool, List[str], List[str]]:
        """
        Validate OpenAPI specification
        
        Returns:
            Tuple: (is_valid, errors, warnings)
        """
        errors = []
        warnings = []
        
        # Check required fields
        if 'openapi' not in spec:
            errors.append('Missing required field: openapi')
        
        if 'info' not in spec:
            errors.append('Missing required field: info')
        
        if 'paths' not in spec:
            errors.append('Missing required field: paths')
        
        # Check OpenAPI version
        openapi_version = spec.get('openapi', '')
        if openapi_version and openapi_version not in OpenAPIValidator.SUPPORTED_VERSIONS:
            warnings.append(f'OpenAPI version {openapi_version} is not in tested versions')
        
        # Validate with openapi-spec-validator if no critical errors
        if not errors:
            try:
                validate_spec(spec)
            except OpenAPISpecValidatorError as e:
                errors.append(f'Specification validation failed: {str(e)}')
            except Exception as e:
                warnings.append(f'Validation warning: {str(e)}')
        
        # Additional checks
        OpenAPIValidator._check_completeness(spec, warnings)
        
        return len(errors) == 0, errors, warnings
    
    @staticmethod
    def _check_completeness(spec: Dict[str, Any], warnings: List[str]):
        """Check for common completeness issues"""
        
        # Check info fields
        info = spec.get('info', {})
        if not info.get('title'):
            warnings.append('API title is missing in info object')
        
        if not info.get('version'):
            warnings.append('API version is missing in info object')
        
        if not info.get('description'):
            warnings.append('API description is missing (helpful for documentation)')
        
        # Check servers
        servers = spec.get('servers', [])
        if not servers:
            warnings.append('No servers defined (add at least one production URL)')
        
        # Check paths
        paths = spec.get('paths', {})
        if not paths:
            warnings.append('No paths/endpoints defined')
        
        for path_name, path_item in paths.items():
            # Check if path has description
            if not path_item.get('description') and not any(
                path_item.get(method, {}).get('summary') 
                for method in ['get', 'post', 'put', 'patch', 'delete']
            ):
                warnings.append(f'Path {path_name} lacks documentation')
    
    @staticmethod
    def get_spec_summary(spec: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate a summary of the specification
        """
        paths = spec.get('paths', {})
        
        endpoint_count = 0
        method_counts = {}
        
        for path_item in paths.values():
            for method in ['get', 'post', 'put', 'patch', 'delete', 'head', 'options']:
                if method in path_item:
                    endpoint_count += 1
                    method_counts[method.upper()] = method_counts.get(method.upper(), 0) + 1
        
        info = spec.get('info', {})
        
        return {
            'title': info.get('title', 'Unknown'),
            'version': info.get('version', 'Unknown'),
            'description': info.get('description', ''),
            'openapi_version': spec.get('openapi', 'Unknown'),
            'total_endpoints': endpoint_count,
            'method_breakdown': method_counts,
            'total_paths': len(paths),
            'has_security_schemes': bool(spec.get('components', {}).get('securitySchemes')),
            'security_schemes': list(spec.get('components', {}).get('securitySchemes', {}).keys()),
            'servers': [s.get('url') for s in spec.get('servers', [])]
        }
