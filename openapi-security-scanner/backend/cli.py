#!/usr/bin/env python3
"""
CLI Tool for OpenAPI Security Scanner
Command-line interface for scanning OpenAPI specifications
"""
import sys
import argparse
import json
import yaml
from pathlib import Path
from typing import Optional
from openapi_validator import OpenAPIValidator
from security_rules import SecurityRulesEngine

class OpenAPIScannerCLI:
    """CLI for OpenAPI Security Scanner"""
    
    def __init__(self):
        self.validator = OpenAPIValidator()
        self.security_engine = SecurityRulesEngine()
    
    def scan(self, spec_input: str, format: str = 'text', output_file: Optional[str] = None):
        """Scan OpenAPI specification"""
        try:
            print(f"[*] Parsing OpenAPI specification...")
            spec_dict, spec_format, parse_warnings = self.validator.parse_spec(spec_input)
            
            print(f"[+] Format detected: {spec_format}")
            
            print(f"[*] Validating specification...")
            is_valid, validation_errors, validation_warnings = self.validator.validate_spec(spec_dict)
            
            if validation_errors:
                print(f"[!] Validation errors found:")
                for error in validation_errors:
                    print(f"    - {error}")
                return False
            
            if validation_warnings:
                print(f"[!] Validation warnings:")
                for warning in validation_warnings:
                    print(f"    - {warning}")
            
            # Get spec summary
            spec_summary = self.validator.get_spec_summary(spec_dict)
            print(f"\n[+] API: {spec_summary['title']} v{spec_summary['version']}")
            print(f"[+] Endpoints: {spec_summary['total_endpoints']}")
            print(f"[+] Security Schemes: {', '.join(spec_summary['security_schemes']) or 'None'}")
            
            print(f"\n[*] Running security scan...")
            security_issues = self.security_engine.scan(spec_dict)
            
            # Format output
            if format == 'json':
                output = self._format_json(security_issues, spec_summary)
            else:
                output = self._format_text(security_issues, spec_summary)
            
            # Output results
            if output_file:
                with open(output_file, 'w') as f:
                    f.write(output)
                print(f"\n[+] Report saved to: {output_file}")
            else:
                print(output)
            
            return True
        
        except ValueError as e:
            print(f"[ERROR] {str(e)}", file=sys.stderr)
            return False
        except Exception as e:
            print(f"[ERROR] Unexpected error: {str(e)}", file=sys.stderr)
            return False
    
    def _format_text(self, issues, spec_summary):
        """Format scan results as text"""
        lines = [
            "\n" + "="*70,
            "OpenAPI Security Scan Report",
            "="*70,
            f"\nAPI: {spec_summary['title']} v{spec_summary['version']}",
            f"OpenAPI Version: {spec_summary['openapi_version']}",
            f"Total Endpoints: {spec_summary['total_endpoints']}",
        ]
        
        # Issue statistics
        total = len(issues)
        critical = sum(1 for i in issues if i.severity.value == 'CRITICAL')
        high = sum(1 for i in issues if i.severity.value == 'HIGH')
        medium = sum(1 for i in issues if i.severity.value == 'MEDIUM')
        low = sum(1 for i in issues if i.severity.value == 'LOW')
        
        lines.append("\n" + "-"*70)
        lines.append("SECURITY SCAN RESULTS")
        lines.append("-"*70)
        lines.append(f"Total Issues: {total}")
        lines.append(f"  🔴 CRITICAL: {critical}")
        lines.append(f"  🟠 HIGH: {high}")
        lines.append(f"  🟡 MEDIUM: {medium}")
        lines.append(f"  🔵 LOW: {low}")
        
        # Detailed issues
        if issues:
            lines.append("\n" + "-"*70)
            lines.append("DETAILED FINDINGS")
            lines.append("-"*70)
            
            for idx, issue in enumerate(issues, 1):
                severity_emoji = {
                    'CRITICAL': '🔴',
                    'HIGH': '🟠',
                    'MEDIUM': '🟡',
                    'LOW': '🔵',
                    'INFO': '⭐'
                }
                
                lines.append(f"\n[{idx}] {severity_emoji.get(issue.severity.value, '')} {issue.severity.value}")
                lines.append(f"    Rule: {issue.rule_id}")
                lines.append(f"    Title: {issue.title}")
                lines.append(f"    Description: {issue.description}")
                lines.append(f"    Path: {issue.path}")
                lines.append(f"    Recommendation: {issue.recommendation}")
                if issue.affected_endpoints:
                    lines.append(f"    Affected: {', '.join(issue.affected_endpoints[:3])}")
        else:
            lines.append("\n✓ No security issues found!")
        
        lines.append("\n" + "="*70)
        return "\n".join(lines)
    
    def _format_json(self, issues, spec_summary):
        """Format scan results as JSON"""
        issue_dicts = [issue.to_dict() for issue in issues]
        
        result = {
            'spec_summary': spec_summary,
            'scan_results': {
                'total_issues': len(issues),
                'critical': sum(1 for i in issues if i.severity.value == 'CRITICAL'),
                'high': sum(1 for i in issues if i.severity.value == 'HIGH'),
                'medium': sum(1 for i in issues if i.severity.value == 'MEDIUM'),
                'low': sum(1 for i in issues if i.severity.value == 'LOW'),
                'issues': issue_dicts
            }
        }
        
        return json.dumps(result, indent=2)

def main():
    parser = argparse.ArgumentParser(
        description='OpenAPI Security Scanner - Scan OpenAPI specs for security issues',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan from file
  %(prog)s scan ./openapi.yaml
  
  # Scan from URL
  %(prog)s scan https://api.example.com/openapi.json
  
  # Output as JSON
  %(prog)s scan ./openapi.yaml --format json
  
  # Save report to file
  %(prog)s scan ./openapi.yaml --output report.txt
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to run')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Scan OpenAPI specification')
    scan_parser.add_argument('spec', help='OpenAPI spec (file path, URL, or inline JSON/YAML)')
    scan_parser.add_argument('--format', choices=['text', 'json'], default='text', help='Output format')
    scan_parser.add_argument('--output', '-o', help='Save report to file')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    cli = OpenAPIScannerCLI()
    
    if args.command == 'scan':
        # Check if spec is a file
        spec_input = args.spec
        if Path(spec_input).exists():
            with open(spec_input, 'r') as f:
                spec_input = f.read()
        
        success = cli.scan(spec_input, format=args.format, output_file=args.output)
        sys.exit(0 if success else 1)

if __name__ == '__main__':
    main()
