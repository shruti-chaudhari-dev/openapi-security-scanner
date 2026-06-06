"""
LLM-powered Security Analysis and Remediation Engine
Uses Claude API to provide intelligent security explanations and fix recommendations
"""
import os
from typing import Dict, Any, Optional
import anthropic

class LLMRemediationEngine:
    """Uses Claude to provide smart remediation advice"""
    
    def __init__(self, api_key: Optional[str] = None):
        """Initialize LLM engine with Claude API"""
        self.client = anthropic.Anthropic(
            api_key=api_key or os.getenv('ANTHROPIC_API_KEY')
        )
        self.model = "claude-3-5-sonnet-20241022"  # Using Sonnet 3.5 for balance of cost and quality
    
    def explain_vulnerability(self, 
                            issue_title: str,
                            issue_description: str,
                            severity: str,
                            context: str = "") -> str:
        """
        Get AI explanation of a security vulnerability in plain English
        
        Args:
            issue_title: Title of the security issue
            issue_description: Technical description
            severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW)
            context: Additional context about the API/endpoint
            
        Returns:
            Human-friendly explanation of the vulnerability
        """
        prompt = f"""You are a security expert. Explain this security vulnerability in clear, non-technical language 
that a developer can understand and act on.

**Issue:** {issue_title}
**Severity:** {severity}
**Description:** {issue_description}
{f'**Context:** {context}' if context else ''}

Provide:
1. What this vulnerability means (1-2 sentences)
2. Why it's dangerous (business impact)
3. Who could exploit it
4. Real-world example of this attack

Be concise and practical. Avoid unnecessary jargon."""

        message = self.client.messages.create(
            model=self.model,
            max_tokens=300,
            messages=[
                {"role": "user", "content": prompt}
            ]
        )
        
        return message.content[0].text
    
    def generate_fix(self,
                    issue_title: str,
                    issue_description: str,
                    technology_stack: str = "Python/Flask") -> str:
        """
        Generate specific fix recommendations for a security issue
        
        Args:
            issue_title: Title of the security issue
            issue_description: Technical description
            technology_stack: What technology is being used
            
        Returns:
            Specific code/config fix recommendations
        """
        prompt = f"""You are an expert API security engineer. Generate a specific, actionable fix for this security issue.

**Issue:** {issue_title}
**Description:** {issue_description}
**Tech Stack:** {technology_stack}

Provide:
1. The root cause (1 sentence)
2. Step-by-step fix (3-5 steps)
3. Code example (if applicable)
4. Testing approach

Format code blocks with proper syntax highlighting.
Be specific and production-ready."""

        message = self.client.messages.create(
            model=self.model,
            max_tokens=500,
            messages=[
                {"role": "user", "content": prompt}
            ]
        )
        
        return message.content[0].text
    
    def generate_openapi_from_mcp(self, mcp_config: Dict[str, Any]) -> str:
        """
        Generate OpenAPI spec from MCP server configuration
        
        Args:
            mcp_config: MCP server configuration dictionary
            
        Returns:
            OpenAPI 3.0 specification as YAML string
        """
        mcp_json = str(mcp_config)  # Convert to string for context
        
        prompt = f"""Convert this MCP (Model Context Protocol) server configuration into an OpenAPI 3.0.0 specification.

**MCP Config:**
```json
{mcp_json}
```

Generate a complete, valid OpenAPI 3.0.0 specification that:
1. Maps MCP resources to OpenAPI paths
2. Maps MCP tools to OpenAPI operations
3. Includes proper security schemes based on MCP auth config
4. Documents request/response schemas
5. Includes authentication requirements

Return ONLY valid YAML that can be parsed directly.
Start with 'openapi: 3.0.0' and ensure all required fields are present."""

        message = self.client.messages.create(
            model=self.model,
            max_tokens=2000,
            messages=[
                {"role": "user", "content": prompt}
            ]
        )
        
        return message.content[0].text
    
    def create_remediation_summary(self, 
                                  issues: list,
                                  api_type: str = "REST API") -> str:
        """
        Create an executive summary of security findings and fix priority
        
        Args:
            issues: List of security issues
            api_type: Type of API (REST API, MCP Server, etc.)
            
        Returns:
            Executive summary with prioritized action items
        """
        issues_text = "\n".join([
            f"- [{i['severity']}] {i['title']}: {i['description']}"
            for i in issues
        ])
        
        prompt = f"""You are a Chief Information Security Officer. Create an executive summary 
of these {api_type} security findings for management.

**Issues Found:**
{issues_text}

Provide:
1. Risk Assessment (overall risk level and impact)
2. Top 3 Priority Fixes (numbered)
3. Timeline for Remediation (quick wins vs. strategic improvements)
4. Resource Requirements (effort estimate)
5. Success Metrics (how to measure improvement)

Keep it concise (max 400 words) but actionable for technical and non-technical stakeholders."""

        message = self.client.messages.create(
            model=self.model,
            max_tokens=400,
            messages=[
                {"role": "user", "content": prompt}
            ]
        )
        
        return message.content[0].text
    
    def suggest_best_practices(self, api_context: str) -> str:
        """
        Generate API security best practices based on context
        
        Args:
            api_context: Description of the API (purpose, scope, users)
            
        Returns:
            Customized best practices recommendations
        """
        prompt = f"""You are an API security architect. Based on this API context, 
provide the top 5 security best practices it should implement.

**API Context:**
{api_context}

For each best practice:
1. Name of the practice
2. Why it's critical for this API
3. Implementation approach (1-2 sentences)
4. How to verify it's working

Be specific and prioritized by risk."""

        message = self.client.messages.create(
            model=self.model,
            max_tokens=400,
            messages=[
                {"role": "user", "content": prompt}
            ]
        )
        
        return message.content[0].text


class LLMAnalyzer:
    """Combines security scanning with LLM analysis"""
    
    def __init__(self):
        self.llm = LLMRemediationEngine()
    
    def analyze_with_llm(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enhance scan results with LLM-powered analysis
        
        Args:
            scan_results: Results from security scanner
            
        Returns:
            Enhanced results with LLM explanations and fix recommendations
        """
        enhanced = {
            "original_results": scan_results,
            "llm_analysis": {
                "issues_explained": [],
                "fixes": [],
                "summary": ""
            }
        }
        
        # Get LLM analysis for each issue
        issues = scan_results.get('security_scan', {}).get('issues', [])[:3]  # Limit to top 3 for cost
        
        for issue in issues:
            try:
                # Explain the issue
                explanation = self.llm.explain_vulnerability(
                    issue_title=issue.get('title'),
                    issue_description=issue.get('description'),
                    severity=issue.get('severity')
                )
                
                # Generate fix
                fix = self.llm.generate_fix(
                    issue_title=issue.get('title'),
                    issue_description=issue.get('description')
                )
                
                enhanced['llm_analysis']['issues_explained'].append({
                    'rule_id': issue.get('rule_id'),
                    'title': issue.get('title'),
                    'explanation': explanation,
                    'fix': fix
                })
            except Exception as e:
                print(f"Error analyzing issue with LLM: {str(e)}")
        
        # Generate executive summary
        try:
            summary = self.llm.create_remediation_summary(issues)
            enhanced['llm_analysis']['summary'] = summary
        except Exception as e:
            print(f"Error generating summary: {str(e)}")
        
        return enhanced
