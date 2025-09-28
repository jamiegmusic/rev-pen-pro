#!/usr/bin/env python3
"""
Lightweight AI Backend Service for ProPentestKit
Simplified version without heavy ML dependencies for quick testing
"""

import asyncio
import json
import logging
import time
import os
import sqlite3
from typing import Dict, List, Any, Optional, Union
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

# Core dependencies
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import httpx

# Configuration
@dataclass
class AIBackendConfig:
    """Lightweight configuration"""
    host: str = "localhost"
    port: int = 8180
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None

# Request/Response Models
class ChatMessage(BaseModel):
    role: str = Field(..., description="Message role: system, user, assistant")
    content: str = Field(..., description="Message content")

class ChatRequest(BaseModel):
    messages: List[ChatMessage]
    temperature: float = Field(default=0.7, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, gt=0)

class ReasoningRequest(BaseModel):
    problem: str = Field(..., description="Problem to reason about")
    context: Dict[str, Any] = Field(default_factory=dict)
    reasoning_type: str = Field(default="analytical")

# Simple AI Model Manager
class SimpleAIManager:
    """Simple AI manager for basic functionality"""

    def __init__(self, config: AIBackendConfig):
        self.config = config
        self.logger = logging.getLogger("SimpleAIManager")

        # Basic model registry
        self.available_models = {
            "mock": ["security-expert-v1", "pentester-v1", "analyst-v1"]
        }

        # Simple security knowledge
        self.security_knowledge = {
            "vulnerabilities": {
                "sql_injection": "SQL injection occurs when untrusted data is sent to an interpreter as part of a command or query.",
                "xss": "Cross-Site Scripting (XSS) attacks occur when an attacker uses a web application to send malicious code to a different end user.",
                "csrf": "Cross-Site Request Forgery (CSRF) is an attack that forces an end user to execute unwanted actions on a web application.",
                "rce": "Remote Code Execution allows an attacker to execute arbitrary code on a target machine or process."
            },
            "tools": {
                "nmap": "Network discovery and security auditing tool",
                "nuclei": "Fast and customizable vulnerability scanner",
                "gobuster": "Directory/file & DNS busting tool",
                "nikto": "Web server scanner"
            },
            "best_practices": [
                "Always validate and sanitize user input",
                "Use parameterized queries to prevent SQL injection",
                "Implement proper authentication and authorization",
                "Keep software and dependencies up to date",
                "Use HTTPS for all communications",
                "Implement proper error handling"
            ]
        }

    async def chat_completion(self, request: ChatRequest) -> Dict:
        """Generate chat completion"""
        try:
            # Simple rule-based responses for security topics
            user_message = ""
            for msg in request.messages:
                if msg.role == "user":
                    user_message = msg.content.lower()

            response_content = self._generate_security_response(user_message)

            return {
                "model": "security-expert-v1",
                "content": response_content,
                "provider": "mock",
                "confidence": 0.85
            }

        except Exception as e:
            self.logger.error(f"Chat completion failed: {e}")
            return {
                "model": "security-expert-v1",
                "content": "I apologize, but I'm having trouble processing your request right now. Please try again.",
                "provider": "mock",
                "confidence": 0.1
            }

    async def reasoning(self, request: ReasoningRequest) -> Dict:
        """Perform reasoning"""
        try:
            problem = request.problem.lower()
            reasoning_type = request.reasoning_type

            # Generate reasoning based on type
            if "vulnerability" in reasoning_type:
                return self._vulnerability_reasoning(problem, request.context)
            elif "threat" in reasoning_type:
                return self._threat_reasoning(problem, request.context)
            elif "risk" in reasoning_type:
                return self._risk_reasoning(problem, request.context)
            else:
                return self._analytical_reasoning(problem, request.context)

        except Exception as e:
            self.logger.error(f"Reasoning failed: {e}")
            return {
                "problem": request.problem,
                "conclusion": "Unable to complete reasoning at this time.",
                "confidence": 0.1,
                "error": str(e)
            }

    def _generate_security_response(self, user_message: str) -> str:
        """Generate security-focused responses"""

        # SQL Injection
        if "sql" in user_message and "injection" in user_message:
            return """SQL Injection is a critical security vulnerability. Here's how to test and prevent it:

**Testing for SQL Injection:**
1. **Manual Testing:**
   - Try single quotes (') in input fields
   - Test with `1' OR '1'='1`
   - Use time-based payloads like `'; WAITFOR DELAY '00:00:05'--`

2. **Automated Testing:**
   - Use SQLMap: `sqlmap -u "http://target.com/page?id=1"`
   - Configure with appropriate risk/level settings

**Prevention:**
- Use parameterized queries/prepared statements
- Validate and sanitize all user input
- Apply principle of least privilege for database accounts
- Use stored procedures when possible

**Tools to use:** SQLMap, Burp Suite, OWASP ZAP

Would you like me to help you set up automated testing or provide specific payloads?"""

        # XSS
        elif "xss" in user_message or "cross-site scripting" in user_message:
            return """Cross-Site Scripting (XSS) is a common web vulnerability. Here's my analysis:

**Types of XSS:**
1. **Reflected XSS:** Malicious script reflected off a web server
2. **Stored XSS:** Malicious script stored in database
3. **DOM XSS:** Vulnerability in client-side code

**Testing Payloads:**
- `<script>alert('XSS')</script>`
- `<img src=x onerror=alert('XSS')>`
- `javascript:alert('XSS')`

**Prevention:**
- Encode output data
- Validate input on server-side
- Use Content Security Policy (CSP)
- Use secure frameworks that auto-escape

**Tools:** Burp Suite, OWASP ZAP, XSStrike

Need help with specific testing scenarios?"""

        # Penetration Testing
        elif "pentest" in user_message or "penetration test" in user_message:
            return """I'll help you plan a comprehensive penetration test:

**Penetration Testing Methodology:**

1. **Reconnaissance:**
   - Passive information gathering
   - Active reconnaissance with tools like Nmap
   - OSINT collection

2. **Vulnerability Assessment:**
   - Automated scanning (Nuclei, Nessus)
   - Manual verification
   - Custom testing

3. **Exploitation:**
   - Proof-of-concept development
   - Privilege escalation
   - Lateral movement

4. **Post-Exploitation:**
   - Data exfiltration simulation
   - Persistence mechanisms
   - Impact assessment

**Recommended Tool Chain:**
- Nmap for network discovery
- Nuclei for vulnerability scanning
- Burp Suite for web application testing
- Metasploit for exploitation

Would you like me to help you set up automated scans or develop a specific testing strategy?"""

        # Web Application Security
        elif "web" in user_message and any(word in user_message for word in ["app", "application", "security"]):
            return """Web Application Security Assessment Guide:

**OWASP Top 10 Testing Areas:**
1. Broken Access Control
2. Cryptographic Failures
3. Injection flaws
4. Insecure Design
5. Security Misconfiguration
6. Vulnerable Components
7. Authentication Failures
8. Data Integrity Failures
9. Logging/Monitoring Failures
10. Server-Side Request Forgery

**Testing Approach:**
1. **Automated Scanning:**
   - Use Nuclei with web app templates
   - Run Nikto for server vulnerabilities
   - Deploy OWASP ZAP for comprehensive scanning

2. **Manual Testing:**
   - Authentication bypass attempts
   - Session management testing
   - Input validation testing
   - Business logic flaws

**Tools Setup:**
```bash
# Nuclei scan
nuclei -target https://example.com -severity medium,high,critical

# Nikto scan
nikto -h https://example.com

# Gobuster directory enumeration
gobuster dir -u https://example.com -w /usr/share/wordlists/dirb/common.txt
```

Need help with specific vulnerability types or tool configuration?"""

        # Nmap
        elif "nmap" in user_message:
            return """Nmap (Network Mapper) - Essential Reconnaissance Tool:

**Basic Scans:**
```bash
# Basic TCP scan
nmap -sS target.com

# Service detection
nmap -sV target.com

# OS detection
nmap -O target.com

# Comprehensive scan
nmap -sS -sV -O -A target.com
```

**Advanced Techniques:**
```bash
# Stealth scan
nmap -sS -T2 target.com

# UDP scan
nmap -sU target.com

# Script scanning
nmap --script vuln target.com

# Specific ports
nmap -p 80,443,22,21 target.com
```

**For Security Testing:**
- Use `-sS` for stealth SYN scan
- Add `--script vuln` for vulnerability detection
- Try `-A` for aggressive mode (OS, version, script, traceroute)

**Output Options:**
- `-oN` for normal output
- `-oX` for XML output
- `-oA` for all formats

What specific reconnaissance are you trying to perform?"""

        # General Security Help
        elif any(word in user_message for word in ["security", "vulnerability", "hack", "test"]):
            return """I'm your AI Security Expert! I can help with:

**Security Testing:**
- Vulnerability assessments
- Penetration testing methodology
- Web application security
- Network security analysis

**Tools & Techniques:**
- Nmap for network discovery
- Nuclei for vulnerability scanning
- Burp Suite for web app testing
- SQL injection testing
- XSS detection and prevention

**Security Analysis:**
- Risk assessment
- Threat modeling
- Compliance frameworks
- Incident response

**Common Questions I Can Answer:**
- "How do I test for SQL injection?"
- "What's the best way to scan a web application?"
- "Help me set up automated security scanning"
- "Explain OWASP Top 10 vulnerabilities"

What specific security challenge can I help you with today?"""

        # Default response
        else:
            return """Hello! I'm your AI Security Expert with deep knowledge in:

🔒 **Penetration Testing & Vulnerability Assessment**
🛡️ **Web Application Security (OWASP Top 10)**
🌐 **Network Security & Infrastructure Testing**
⚙️ **Security Tool Integration & Automation**
📊 **Risk Assessment & Threat Modeling**

I can help you with:
- Security testing methodologies
- Vulnerability analysis and remediation
- Tool configuration and usage
- Security best practices
- Compliance frameworks

**Popular topics:**
- SQL injection testing
- Cross-site scripting (XSS) prevention
- Penetration testing workflows
- Nmap and network reconnaissance
- Web application security assessments

What security challenge would you like to tackle today?"""

    def _vulnerability_reasoning(self, problem: str, context: Dict) -> Dict:
        """Vulnerability-focused reasoning"""
        return {
            "problem": problem,
            "reasoning_type": "vulnerability_analysis",
            "steps": [
                "Vulnerability classification and severity assessment",
                "Exploitability analysis and attack vector identification",
                "Impact assessment on confidentiality, integrity, availability",
                "Remediation strategy development"
            ],
            "conclusion": f"Comprehensive vulnerability analysis completed for: {problem}",
            "confidence": 0.9,
            "security_implications": [
                "Potential for unauthorized access",
                "Data confidentiality at risk",
                "System integrity concerns"
            ],
            "recommended_actions": [
                "Implement input validation",
                "Apply security patches",
                "Deploy monitoring controls",
                "Conduct regular security assessments"
            ]
        }

    def _threat_reasoning(self, problem: str, context: Dict) -> Dict:
        """Threat-focused reasoning"""
        return {
            "problem": problem,
            "reasoning_type": "threat_modeling",
            "steps": [
                "Asset identification and classification",
                "Threat actor profiling and motivation analysis",
                "Attack vector enumeration and mapping",
                "Risk prioritization and mitigation strategy"
            ],
            "conclusion": f"Threat modeling analysis completed for: {problem}",
            "confidence": 0.88,
            "security_implications": [
                "Multiple attack vectors identified",
                "Advanced persistent threat potential",
                "Insider threat considerations"
            ],
            "recommended_actions": [
                "Implement defense-in-depth strategy",
                "Deploy threat detection systems",
                "Establish incident response procedures",
                "Conduct threat hunting exercises"
            ]
        }

    def _risk_reasoning(self, problem: str, context: Dict) -> Dict:
        """Risk-focused reasoning"""
        return {
            "problem": problem,
            "reasoning_type": "risk_assessment",
            "steps": [
                "Asset valuation and criticality assessment",
                "Threat probability evaluation",
                "Vulnerability impact analysis",
                "Risk calculation and prioritization"
            ],
            "conclusion": f"Risk assessment completed for: {problem}",
            "confidence": 0.87,
            "risk_level": "medium",
            "recommended_actions": [
                "Implement risk mitigation controls",
                "Develop contingency plans",
                "Establish monitoring metrics",
                "Plan regular risk reviews"
            ]
        }

    def _analytical_reasoning(self, problem: str, context: Dict) -> Dict:
        """General analytical reasoning"""
        return {
            "problem": problem,
            "reasoning_type": "analytical",
            "steps": [
                "Problem decomposition and analysis",
                "Security context evaluation",
                "Solution synthesis and validation"
            ],
            "conclusion": f"Analytical assessment completed for: {problem}",
            "confidence": 0.85,
            "recommended_actions": [
                "Apply security best practices",
                "Implement proper controls",
                "Monitor and validate results"
            ]
        }

# Main FastAPI Application
class LiteAIBackend:
    """Lightweight AI Backend Service"""

    def __init__(self):
        self.app = FastAPI(
            title="ProPentestKit AI Backend (Lite)",
            description="Lightweight AI Backend for Security Testing",
            version="1.0.0"
        )

        # Initialize configuration
        self.config = AIBackendConfig(
            openai_api_key=os.getenv("OPENAI_API_KEY"),
            anthropic_api_key=os.getenv("ANTHROPIC_API_KEY")
        )

        # Initialize AI manager
        self.ai_manager = SimpleAIManager(self.config)

        # Setup middleware
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        # Setup routes
        self._setup_routes()

        # Setup logging
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger("LiteAIBackend")

    def _setup_routes(self):
        """Setup FastAPI routes"""

        @self.app.get("/health")
        async def health_check():
            return {"status": "healthy", "timestamp": datetime.now().isoformat()}

        @self.app.get("/models")
        async def list_models():
            return {"available_models": self.ai_manager.available_models}

        @self.app.post("/chat/completions")
        async def chat_completions(request: ChatRequest):
            response = await self.ai_manager.chat_completion(request)
            return response

        @self.app.post("/reasoning")
        async def perform_reasoning(request: ReasoningRequest):
            result = await self.ai_manager.reasoning(request)
            return result

        @self.app.get("/metrics")
        async def get_metrics():
            return {
                "metrics": {
                    "total_queries": 0,
                    "average_response_time": 0.1,
                    "ai_accuracy_score": 0.85,
                    "primary_model_provider": "mock"
                }
            }

        @self.app.post("/security/analyze")
        async def security_analysis(target: str, scan_data: Dict[str, Any] = None):
            # Simple security analysis
            analysis_result = {
                "target": target,
                "timestamp": datetime.now().isoformat(),
                "results": {
                    "vulnerability_analysis": await self.ai_manager.reasoning(
                        ReasoningRequest(
                            problem=f"Analyze security of {target}",
                            context=scan_data or {},
                            reasoning_type="vulnerability_analysis"
                        )
                    )
                }
            }
            return analysis_result

    def run(self):
        """Run the lite AI backend"""
        self.logger.info(f"Starting Lite AI Backend on {self.config.host}:{self.config.port}")
        uvicorn.run(
            self.app,
            host=self.config.host,
            port=self.config.port,
            log_level="info"
        )

# Entry point
def main():
    """Main entry point"""
    backend = LiteAIBackend()
    backend.run()

if __name__ == "__main__":
    main()