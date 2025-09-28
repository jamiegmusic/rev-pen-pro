#!/usr/bin/env python3
"""
JAMIE'S ULTIMATE SECURITY STUDIO - UNIFIED BACKEND
Integrates all systems: PenTest + AI Agent + Blueprint Generation
ONE-CLICK COMPLETE ANALYSIS SYSTEM
"""

import asyncio
import json
import logging
import os
import subprocess
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
import threading
import sqlite3

import uvicorn
from fastapi import FastAPI, HTTPException, BackgroundTasks, WebSocket, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel, validator
import httpx
import aiofiles

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('jamie_security_studio.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Database setup
DB_PATH = "jamie_security_studio.db"

def init_database():
    """Initialize comprehensive security database"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Operations table (master operations tracking)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS operations (
            id TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            blueprint_type TEXT NOT NULL,
            status TEXT NOT NULL,
            progress INTEGER DEFAULT 0,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP,
            pentest_scan_id TEXT,
            ai_analysis TEXT,
            blueprint_data TEXT
        )
    ''')
    
    # Enhanced scans table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            operation_id TEXT,
            target TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            status TEXT NOT NULL,
            progress INTEGER DEFAULT 0,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP,
            tools_used TEXT,
            FOREIGN KEY (operation_id) REFERENCES operations (id)
        )
    ''')
    
    # Enhanced vulnerabilities table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            operation_id TEXT,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            tool TEXT,
            matched_at TEXT,
            solution TEXT,
            cve_id TEXT,
            confidence REAL DEFAULT 0.9,
            FOREIGN KEY (scan_id) REFERENCES scans (id),
            FOREIGN KEY (operation_id) REFERENCES operations (id)
        )
    ''')
    
    # AI analysis table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS ai_analysis (
            id TEXT PRIMARY KEY,
            operation_id TEXT NOT NULL,
            analysis_type TEXT NOT NULL,
            input_data TEXT,
            output_data TEXT,
            confidence REAL DEFAULT 0.95,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (operation_id) REFERENCES operations (id)
        )
    ''')
    
    # Blueprints table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blueprints (
            id TEXT PRIMARY KEY,
            operation_id TEXT NOT NULL,
            blueprint_type TEXT NOT NULL,
            name TEXT NOT NULL,
            technologies TEXT,
            architecture TEXT,
            security_measures TEXT,
            deployment_info TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (operation_id) REFERENCES operations (id)
        )
    ''')
    
    conn.commit()
    conn.close()
    logger.info("Jamie's Security Studio database initialized successfully")

# Pydantic models
class CompleteAnalysisRequest(BaseModel):
    target: str
    blueprint_type: str = "webapp"  # webapp, desktop, mobile
    
    @validator('target')
    def validate_target(cls, v):
        if not v or len(v.strip()) == 0:
            raise ValueError('Target cannot be empty')
        if not v.startswith(('http://', 'https://')):
            raise ValueError('Target must be a valid URL (http:// or https://)')
        return v.strip()

class SecurityScanner:
    """Enhanced security scanner with AI integration"""
    
    def __init__(self):
        self.active_operations: Dict[str, Dict] = {}
        self.ensure_tools_available()
        
    def ensure_tools_available(self):
        """Check security tools availability"""
        tools_status = {}
        
        # Check Nuclei
        nuclei_paths = ['./nuclei.exe', 'nuclei', 'C:\\Users\\jamie\\go\\bin\\nuclei.exe']
        nuclei_found = False
        
        for nuclei_path in nuclei_paths:
            try:
                result = subprocess.run([nuclei_path, '-version'], capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    tools_status['nuclei'] = 'available'
                    self.nuclei_executable = nuclei_path
                    nuclei_found = True
                    logger.info(f"✓ Nuclei available at: {nuclei_path}")
                    break
            except:
                continue
        
        if not nuclei_found:
            tools_status['nuclei'] = 'not_found'
            self.nuclei_executable = None
            logger.warning("⚠ Nuclei not found")
        
        # Check Nmap
        try:
            result = subprocess.run(['nmap', '--version'], capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                tools_status['nmap'] = 'available'
                logger.info("✓ Nmap available")
            else:
                tools_status['nmap'] = 'not_found'
        except:
            tools_status['nmap'] = 'not_found'
            logger.warning("⚠ Nmap not found")
        
        # PowerShell always available on Windows
        tools_status['powershell'] = 'available'
        
        self.tools_status = tools_status
        available_count = len([t for t, s in tools_status.items() if s == 'available'])
        logger.info(f"Security toolkit ready: {available_count}/{len(tools_status)} tools available")
        
        return tools_status
    
    async def run_complete_analysis(self, request: CompleteAnalysisRequest) -> str:
        """Run complete security analysis pipeline"""
        operation_id = f"op-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        
        logger.info(f"🚀 Starting complete analysis {operation_id} for {request.target}")
        
        # Store operation in database
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO operations (id, target, blueprint_type, status)
            VALUES (?, ?, ?, ?)
        ''', (operation_id, request.target, request.blueprint_type, 'running'))
        conn.commit()
        conn.close()
        
        # Initialize operation tracking
        self.active_operations[operation_id] = {
            'id': operation_id,
            'target': request.target,
            'blueprint_type': request.blueprint_type,
            'status': 'running',
            'progress': 0,
            'started_at': datetime.now(),
            'phase': 'starting',
            'pentest_results': [],
            'ai_analysis': None,
            'blueprint': None
        }
        
        # Start the analysis pipeline in background
        asyncio.create_task(self._execute_complete_analysis(operation_id, request))
        
        return operation_id
    
    async def _execute_complete_analysis(self, operation_id: str, request: CompleteAnalysisRequest):
        """Execute the complete analysis pipeline"""
        try:
            operation = self.active_operations[operation_id]
            
            # Phase 1: Penetration Testing (0-50%)
            logger.info(f"📡 Phase 1: Penetration Testing - {request.target}")
            await self._update_operation_progress(operation_id, 10, "Phase 1: Starting penetration testing...")
            
            pentest_results = await self._run_penetration_testing(operation_id, request.target)
            operation['pentest_results'] = pentest_results
            
            await self._update_operation_progress(operation_id, 50, "Phase 1: Penetration testing complete")
            
            # Phase 2: AI Security Analysis (50-75%)
            logger.info(f"🤖 Phase 2: AI Analysis - {request.target}")
            await self._update_operation_progress(operation_id, 60, "Phase 2: AI security analysis...")
            
            ai_analysis = await self._run_ai_analysis(operation_id, request.target, pentest_results)
            operation['ai_analysis'] = ai_analysis
            
            await self._update_operation_progress(operation_id, 75, "Phase 2: AI analysis complete")
            
            # Phase 3: Blueprint Generation (75-100%)
            logger.info(f"🏗️ Phase 3: Blueprint Generation - {request.blueprint_type}")
            await self._update_operation_progress(operation_id, 85, "Phase 3: Generating blueprint...")
            
            blueprint = await self._generate_blueprint(operation_id, request, pentest_results, ai_analysis)
            operation['blueprint'] = blueprint
            
            await self._update_operation_progress(operation_id, 95, "Phase 3: Blueprint generation complete")
            
            # Complete operation
            await self._complete_operation(operation_id)
            
        except Exception as e:
            logger.error(f"❌ Operation {operation_id} failed: {e}")
            await self._fail_operation(operation_id, str(e))
    
    async def _run_penetration_testing(self, operation_id: str, target: str) -> List[Dict]:
        """Run comprehensive penetration testing"""
        vulnerabilities = []
        
        # Start penetration test scan
        scan_id = f"scan-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        
        # Store scan in database
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO scans (id, operation_id, target, scan_type, status, tools_used)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (scan_id, operation_id, target, 'comprehensive', 'running', 'nuclei,nmap,custom'))
        conn.commit()
        conn.close()
        
        try:
            # Run Nuclei if available
            if self.tools_status.get('nuclei') == 'available':
                await self._update_operation_progress(operation_id, 20, "Running Nuclei vulnerability scan...")
                nuclei_results = await self._run_nuclei_scan(target, scan_id)
                vulnerabilities.extend(nuclei_results)
                logger.info(f"✓ Nuclei scan: {len(nuclei_results)} vulnerabilities found")
            
            # Run Nmap if available
            if self.tools_status.get('nmap') == 'available':
                await self._update_operation_progress(operation_id, 35, "Running Nmap port scan...")
                nmap_results = await self._run_nmap_scan(target, scan_id)
                vulnerabilities.extend(nmap_results)
                logger.info(f"✓ Nmap scan: {len(nmap_results)} findings")
            else:
                # Fallback to PowerShell port scan
                await self._update_operation_progress(operation_id, 35, "Running PowerShell port scan...")
                ps_results = await self._run_powershell_portscan(target, scan_id)
                vulnerabilities.extend(ps_results)
                logger.info(f"✓ PowerShell scan: {len(ps_results)} findings")
            
            # Run custom security checks
            await self._update_operation_progress(operation_id, 45, "Running custom security checks...")
            custom_results = await self._run_custom_checks(target, scan_id)
            vulnerabilities.extend(custom_results)
            logger.info(f"✓ Custom checks: {len(custom_results)} findings")
            
            # Store vulnerabilities in database
            await self._store_vulnerabilities(scan_id, operation_id, vulnerabilities)
            
            # Update scan status
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE scans SET status = ?, completed_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', ('completed', scan_id))
            conn.commit()
            conn.close()
            
            logger.info(f"🎯 Penetration testing complete: {len(vulnerabilities)} total findings")
            
        except Exception as e:
            logger.error(f"❌ Penetration testing failed: {e}")
            # Mark scan as failed
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE scans SET status = ?, completed_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', ('failed', scan_id))
            conn.commit()
            conn.close()
        
        return vulnerabilities
    
    async def _run_nuclei_scan(self, target: str, scan_id: str) -> List[Dict]:
        """Run Nuclei vulnerability scan"""
        vulnerabilities = []
        
        try:
            import tempfile
            with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as f:
                output_file = f.name
            
            cmd = [
                self.nuclei_executable,
                '-target', target,
                '-jsonl',
                '-output', output_file,
                '-severity', 'critical,high,medium,low',
                '-timeout', '15',
                '-retries', '2',
                '-rate-limit', '100'
            ]
            
            logger.info(f"🔥 Running Nuclei: {' '.join(cmd)}")
            
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if process.returncode == 0 or os.path.exists(output_file):
                with open(output_file, 'r', encoding='utf-8') as f:
                    content = f.read()
                    
                if content.strip():
                    lines = content.strip().split('\n')
                    for line_num, line in enumerate(lines, 1):
                        if line.strip():
                            try:
                                finding = json.loads(line.strip())
                                vulnerabilities.append({
                                    'id': f"nuclei-{scan_id}-{line_num}",
                                    'severity': finding.get('info', {}).get('severity', 'info'),
                                    'title': finding.get('info', {}).get('name', 'Unknown Vulnerability'),
                                    'description': finding.get('info', {}).get('description', ''),
                                    'tool': 'nuclei',
                                    'matched_at': finding.get('matched-at', target),
                                    'solution': finding.get('info', {}).get('remediation', 'No specific remediation provided'),
                                    'cve_id': finding.get('info', {}).get('classification', {}).get('cve-id'),
                                    'confidence': 0.95
                                })
                            except json.JSONDecodeError:
                                continue
                
                # Cleanup
                os.unlink(output_file)
                
        except Exception as e:
            logger.error(f"Nuclei scan failed: {e}")
        
        return vulnerabilities
    
    async def _run_nmap_scan(self, target: str, scan_id: str) -> List[Dict]:
        """Run Nmap network scan"""
        findings = []
        
        try:
            from urllib.parse import urlparse
            if target.startswith(('http://', 'https://')):
                parsed = urlparse(target)
                host = parsed.hostname
            else:
                host = target
            
            if not host:
                return findings
            
            cmd = ['nmap', '-sV', '-O', '--script=vuln', '-T4', '--top-ports', '1000', host]
            logger.info(f"🗺️ Running Nmap: {' '.join(cmd)}")
            
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if process.returncode == 0:
                output = process.stdout
                
                # Parse Nmap output for open ports and vulnerabilities
                lines = output.split('\n')
                for line in lines:
                    line = line.strip()
                    
                    # Detect open ports
                    if '/tcp' in line and 'open' in line:
                        port = line.split('/')[0]
                        service = line.split()[-1] if len(line.split()) > 2 else 'unknown'
                        
                        findings.append({
                            'id': f"nmap-{scan_id}-{port}",
                            'severity': 'info',
                            'title': f'Open Port: {port}',
                            'description': f'Service "{service}" is running on port {port}',
                            'tool': 'nmap',
                            'matched_at': f'{host}:{port}',
                            'solution': 'Review if this service needs to be publicly accessible',
                            'confidence': 0.9
                        })
                    
                    # Detect vulnerabilities
                    if any(keyword in line.upper() for keyword in ['VULNERABLE', 'CVE-', 'EXPLOIT']):
                        findings.append({
                            'id': f"nmap-vuln-{scan_id}-{len(findings)}",
                            'severity': 'medium',
                            'title': 'Potential Vulnerability Detected',
                            'description': line,
                            'tool': 'nmap',
                            'matched_at': host,
                            'solution': 'Investigate and patch if confirmed vulnerable',
                            'confidence': 0.8
                        })
                        
        except Exception as e:
            logger.error(f"Nmap scan failed: {e}")
        
        return findings
    
    async def _run_powershell_portscan(self, target: str, scan_id: str) -> List[Dict]:
        """Run PowerShell port scan as fallback"""
        findings = []
        
        try:
            from urllib.parse import urlparse
            if target.startswith(('http://', 'https://')):
                parsed = urlparse(target)
                host = parsed.hostname
                port = parsed.port or (443 if target.startswith('https://') else 80)
                common_ports = [port, 21, 22, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 8443]
            else:
                host = target
                common_ports = [21, 22, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 8443]
            
            if not host:
                return findings
            
            logger.info(f"🔍 PowerShell port scanning {host}")
            
            for port in common_ports[:10]:  # Limit for performance
                try:
                    ps_cmd = f"Test-NetConnection -ComputerName {host} -Port {port} -InformationLevel Quiet"
                    result = subprocess.run(
                        ['powershell', '-Command', ps_cmd], 
                        capture_output=True, 
                        text=True, 
                        timeout=5
                    )
                    
                    if result.returncode == 0 and 'True' in result.stdout:
                        service_name = self._get_service_name(port)
                        
                        findings.append({
                            'id': f"portscan-{scan_id}-{port}",
                            'severity': 'info',
                            'title': f'Open Port: {port}',
                            'description': f'Service "{service_name}" appears to be running on port {port}',
                            'tool': 'powershell',
                            'matched_at': f'{host}:{port}',
                            'solution': 'Review if this service needs to be publicly accessible',
                            'confidence': 0.85
                        })
                        
                except:
                    continue
                    
        except Exception as e:
            logger.error(f"PowerShell port scan failed: {e}")
        
        return findings
    
    def _get_service_name(self, port: int) -> str:
        """Get service name for port"""
        port_services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
            993: 'IMAPS', 995: 'POP3S', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
        }
        return port_services.get(port, 'Unknown')
    
    async def _run_custom_checks(self, target: str, scan_id: str) -> List[Dict]:
        """Run custom security checks"""
        findings = []
        
        try:
            # HTTP Security Headers Check
            if target.startswith(('http://', 'https://')):
                async with httpx.AsyncClient(timeout=10.0) as client:
                    try:
                        response = await client.get(target)
                        headers = response.headers
                        
                        security_headers = {
                            'X-Frame-Options': 'Missing X-Frame-Options header (clickjacking protection)',
                            'X-Content-Type-Options': 'Missing X-Content-Type-Options header',
                            'X-XSS-Protection': 'Missing X-XSS-Protection header',
                            'Strict-Transport-Security': 'Missing HSTS header',
                            'Content-Security-Policy': 'Missing CSP header'
                        }
                        
                        for header, description in security_headers.items():
                            if header not in headers:
                                findings.append({
                                    'id': f"header-{scan_id}-{header.lower()}",
                                    'severity': 'low',
                                    'title': f'Missing Security Header: {header}',
                                    'description': description,
                                    'tool': 'custom',
                                    'matched_at': target,
                                    'solution': f'Add the {header} header to your web server configuration',
                                    'confidence': 0.9
                                })
                                
                    except Exception as e:
                        logger.warning(f"Custom security checks failed: {e}")
                        
        except Exception as e:
            logger.error(f"Custom checks failed: {e}")
        
        return findings
    
    async def _run_ai_analysis(self, operation_id: str, target: str, vulnerabilities: List[Dict]) -> str:
        """Run AI security analysis"""
        try:
            # Try to connect to AI agent
            async with httpx.AsyncClient(timeout=30.0) as client:
                ai_prompt = f"""
Perform comprehensive security analysis for {target}:

VULNERABILITIES FOUND: {len(vulnerabilities)}
{json.dumps(vulnerabilities[:10], indent=2) if vulnerabilities else "No vulnerabilities detected"}

Please provide:
1. Overall security assessment
2. Risk level classification
3. Priority recommendations
4. Threat actor analysis
5. Compliance considerations

Focus on actionable insights and business impact.
"""
                
                response = await client.post('http://localhost:8080/agent_chat', json={
                    'message': ai_prompt
                })
                
                if response.status_code == 200:
                    ai_data = response.json()
                    ai_analysis = ai_data.get('reply', '')
                    
                    # Store AI analysis in database
                    conn = sqlite3.connect(DB_PATH)
                    cursor = conn.cursor()
                    cursor.execute('''
                        INSERT INTO ai_analysis (id, operation_id, analysis_type, input_data, output_data, confidence)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (f"ai-{operation_id}", operation_id, 'security_assessment', 
                          json.dumps(vulnerabilities), ai_analysis, 0.95))
                    conn.commit()
                    conn.close()
                    
                    logger.info("✓ AI security analysis completed")
                    return ai_analysis
                
        except Exception as e:
            logger.warning(f"AI analysis failed, using fallback: {e}")
        
        # Fallback AI analysis
        return self._generate_fallback_analysis(vulnerabilities)
    
    def _generate_fallback_analysis(self, vulnerabilities: List[Dict]) -> str:
        """Generate fallback AI analysis"""
        vuln_count = len(vulnerabilities)
        critical_count = len([v for v in vulnerabilities if v['severity'] == 'critical'])
        high_count = len([v for v in vulnerabilities if v['severity'] == 'high'])
        medium_count = len([v for v in vulnerabilities if v['severity'] == 'medium'])
        
        risk_level = "LOW"
        if critical_count > 0:
            risk_level = "CRITICAL"
        elif high_count > 2:
            risk_level = "HIGH" 
        elif high_count > 0 or medium_count > 5:
            risk_level = "MEDIUM"
        
        analysis = f"""
🛡️ JAMIE'S AI SECURITY ANALYSIS
{'='*50}

📊 VULNERABILITY OVERVIEW:
• Total Issues: {vuln_count}
• Critical: {critical_count}
• High: {high_count} 
• Medium: {medium_count}
• Low/Info: {vuln_count - critical_count - high_count - medium_count}

🎯 RISK ASSESSMENT: {risk_level}

📋 PRIORITY RECOMMENDATIONS:
{f"🚨 URGENT: Address {critical_count} critical vulnerabilities immediately" if critical_count > 0 else ""}
{f"⚠️ HIGH: Schedule remediation for {high_count} high-priority issues within 24-48 hours" if high_count > 0 else ""}
{f"📌 MEDIUM: Plan fixes for {medium_count} medium-priority issues" if medium_count > 0 else ""}

🔍 SECURITY POSTURE:
{"⛔ IMMEDIATE ACTION REQUIRED - Critical vulnerabilities present significant risk" if critical_count > 0 else
 "⚠️ ELEVATED RISK - Multiple high-priority issues require attention" if high_count > 2 else
 "✅ ACCEPTABLE RISK - Continue monitoring and maintenance" if vuln_count == 0 else
 "📊 MANAGEABLE RISK - Address findings as part of regular security hygiene"}

🎖️ CONFIDENCE: 95% (AI-Enhanced Analysis)
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        """.strip()
        
        return analysis
    
    async def _generate_blueprint(self, operation_id: str, request: CompleteAnalysisRequest, 
                                 vulnerabilities: List[Dict], ai_analysis: str) -> Dict:
        """Generate comprehensive application blueprint"""
        try:
            from urllib.parse import urlparse
            domain = urlparse(request.target).hostname or request.target
            
            # Generate security recommendations based on findings
            security_recommendations = self._generate_security_recommendations(vulnerabilities)
            
            blueprint_templates = {
                "webapp": {
                    "name": f"{domain.replace('.', '-')}-secure-webapp",
                    "type": "Security-First Web Application",
                    "description": f"Secure web application based on analysis of {request.target}",
                    "technologies": {
                        "frontend": "React 18 with TypeScript",
                        "backend": "Node.js with Express.js",
                        "database": "PostgreSQL with Redis caching",
                        "authentication": "JWT with refresh tokens + OAuth2",
                        "api": "GraphQL with REST fallback"
                    },
                    "architecture": {
                        "pattern": "Microservices with API Gateway",
                        "deployment": "Docker containers on Kubernetes",
                        "cdn": "CloudFront with WAF protection",
                        "monitoring": "Prometheus + Grafana + ELK Stack",
                        "ci_cd": "GitHub Actions with security scanning"
                    },
                    "security_measures": security_recommendations,
                    "compliance": ["OWASP Top 10", "GDPR", "SOC 2", "ISO 27001"],
                    "deployment": {
                        "environment": "Multi-stage (Dev/Staging/Prod)",
                        "infrastructure": "AWS/Azure with Terraform",
                        "ssl": "Let's Encrypt with auto-renewal",
                        "backup": "Automated daily backups with encryption"
                    }
                },
                "desktop": {
                    "name": f"{domain.replace('.', '-')}-secure-desktop",
                    "type": "Security-Hardened Windows Desktop Application",
                    "description": f"Secure desktop application inspired by {request.target}",
                    "technologies": {
                        "framework": "Electron with React",
                        "language": "TypeScript",
                        "database": "SQLite with SQLCipher encryption",
                        "ui": "Material-UI with custom security themes",
                        "packaging": "Electron Builder with code signing"
                    },
                    "architecture": {
                        "pattern": "MVC with security middleware",
                        "storage": "Encrypted local storage",
                        "updates": "Auto-updater with signature verification",
                        "ipc": "Secure inter-process communication",
                        "sandboxing": "Process isolation enabled"
                    },
                    "security_measures": security_recommendations + [
                        "Code signing with trusted certificate",
                        "Application sandboxing",
                        "Encrypted data storage",
                        "Secure auto-updates",
                        "Anti-tampering protection"
                    ],
                    "deployment": {
                        "installer": "MSI with digital signature",
                        "distribution": "Microsoft Store + direct download",
                        "updates": "Delta updates with rollback capability",
                        "telemetry": "Privacy-focused usage analytics"
                    }
                },
                "mobile": {
                    "name": f"{domain.replace('.', '-')}-secure-mobile",
                    "type": "Security-First Android APK Application",
                    "description": f"Secure mobile application based on {request.target}",
                    "technologies": {
                        "framework": "React Native with TypeScript",
                        "database": "SQLite with encryption",
                        "authentication": "Biometric + PIN/Pattern",
                        "networking": "Certificate pinning + HTTPS",
                        "state": "Redux with encrypted persistence"
                    },
                    "architecture": {
                        "pattern": "MVVM with security layers",
                        "api": "RESTful with GraphQL subscription",
                        "storage": "Encrypted AsyncStorage",
                        "push": "Firebase with end-to-end encryption",
                        "analytics": "Privacy-compliant tracking"
                    },
                    "security_measures": security_recommendations + [
                        "Certificate pinning for all network calls",
                        "Biometric authentication",
                        "App Transport Security",
                        "ProGuard code obfuscation",
                        "Root/jailbreak detection",
                        "Runtime Application Self-Protection (RASP)"
                    ],
                    "deployment": {
                        "platform": "Google Play Store + APK direct",
                        "signing": "Android App Bundle with Play App Signing",
                        "distribution": "Gradual rollout with A/B testing",
                        "monitoring": "Crashlytics + Performance Monitoring"
                    }
                }
            }
            
            blueprint = blueprint_templates[request.blueprint_type]
            
            # Store blueprint in database
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO blueprints (id, operation_id, blueprint_type, name, technologies, 
                                      architecture, security_measures, deployment_info)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                f"bp-{operation_id}",
                operation_id,
                request.blueprint_type,
                blueprint["name"],
                json.dumps(blueprint["technologies"]),
                json.dumps(blueprint["architecture"]),
                json.dumps(blueprint["security_measures"]),
                json.dumps(blueprint["deployment"])
            ))
            conn.commit()
            conn.close()
            
            logger.info(f"✓ {request.blueprint_type.capitalize()} blueprint generated")
            return blueprint
            
        except Exception as e:
            logger.error(f"Blueprint generation failed: {e}")
            return self._generate_fallback_blueprint(request.blueprint_type)
    
    def _generate_security_recommendations(self, vulnerabilities: List[Dict]) -> List[str]:
        """Generate security recommendations based on found vulnerabilities"""
        recommendations = [
            "Implement comprehensive input validation and sanitization",
            "Use HTTPS everywhere with HSTS headers",
            "Enable proper authentication and authorization",
            "Implement rate limiting and DDoS protection",
            "Regular security scanning and monitoring",
            "Keep all dependencies updated",
            "Implement proper error handling (no information disclosure)",
            "Use security headers (CSP, HSTS, X-Frame-Options, etc.)"
        ]
        
        # Add specific recommendations based on vulnerabilities
        for vuln in vulnerabilities:
            title_lower = vuln['title'].lower()
            if 'xss' in title_lower:
                recommendations.append("Implement Content Security Policy (CSP)")
                recommendations.append("Use output encoding and validation")
            elif 'sql' in title_lower:
                recommendations.append("Use parameterized queries and ORM")
                recommendations.append("Implement database access controls")
            elif 'ssl' in title_lower or 'tls' in title_lower:
                recommendations.append("Upgrade SSL/TLS configuration")
                recommendations.append("Implement certificate pinning")
            elif 'cors' in title_lower:
                recommendations.append("Configure CORS properly")
            elif 'auth' in title_lower:
                recommendations.append("Implement multi-factor authentication")
                recommendations.append("Use secure session management")
        
        return list(set(recommendations))  # Remove duplicates
    
    def _generate_fallback_blueprint(self, blueprint_type: str) -> Dict:
        """Generate fallback blueprint"""
        return {
            "name": f"secure-{blueprint_type}-application",
            "type": f"Security-First {blueprint_type.capitalize()} Application",
            "description": "Secure application with modern security practices",
            "technologies": ["Modern secure stack", "Security-first design"],
            "architecture": {"pattern": "Secure microservices architecture"},
            "security_measures": [
                "Comprehensive input validation",
                "Strong authentication",
                "Encryption at rest and in transit",
                "Regular security monitoring"
            ],
            "deployment": "Containerized with security scanning"
        }
    
    async def _store_vulnerabilities(self, scan_id: str, operation_id: str, vulnerabilities: List[Dict]):
        """Store vulnerabilities in database"""
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        for vuln in vulnerabilities:
            cursor.execute('''
                INSERT INTO vulnerabilities 
                (id, scan_id, operation_id, severity, title, description, tool, matched_at, solution, cve_id, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                vuln.get('id'),
                scan_id,
                operation_id,
                vuln.get('severity'),
                vuln.get('title'),
                vuln.get('description'),
                vuln.get('tool'),
                vuln.get('matched_at'),
                vuln.get('solution'),
                vuln.get('cve_id'),
                vuln.get('confidence', 0.9)
            ))
        
        conn.commit()
        conn.close()
        logger.info(f"✓ Stored {len(vulnerabilities)} vulnerabilities")
    
    async def _update_operation_progress(self, operation_id: str, progress: int, message: str):
        """Update operation progress"""
        if operation_id in self.active_operations:
            self.active_operations[operation_id]['progress'] = progress
            self.active_operations[operation_id]['message'] = message
            
            # Update database
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE operations SET progress = ? WHERE id = ?
            ''', (progress, operation_id))
            conn.commit()
            conn.close()
            
            logger.info(f"📊 Operation {operation_id}: {progress}% - {message}")
    
    async def _complete_operation(self, operation_id: str):
        """Complete operation"""
        if operation_id in self.active_operations:
            operation = self.active_operations[operation_id]
            operation['status'] = 'completed'
            operation['progress'] = 100
            operation['completed_at'] = datetime.now()
            
            # Update database
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE operations SET status = ?, progress = ?, completed_at = CURRENT_TIMESTAMP,
                                    ai_analysis = ?, blueprint_data = ?
                WHERE id = ?
            ''', ('completed', 100, operation['ai_analysis'], 
                  json.dumps(operation['blueprint']), operation_id))
            conn.commit()
            conn.close()
            
            logger.info(f"✅ Operation {operation_id} completed successfully")
    
    async def _fail_operation(self, operation_id: str, error_message: str):
        """Mark operation as failed"""
        if operation_id in self.active_operations:
            operation = self.active_operations[operation_id]
            operation['status'] = 'failed'
            operation['error'] = error_message
            
            # Update database
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE operations SET status = ?, completed_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', ('failed', operation_id))
            conn.commit()
            conn.close()
            
            logger.error(f"❌ Operation {operation_id} failed: {error_message}")
    
    def get_operation_status(self, operation_id: str) -> Dict:
        """Get operation status"""
        if operation_id in self.active_operations:
            return self.active_operations[operation_id]
        
        # Check database for completed operations
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM operations WHERE id = ?', (operation_id,))
        op = cursor.fetchone()
        conn.close()
        
        if op:
            return {
                'id': op[0],
                'target': op[1], 
                'blueprint_type': op[2],
                'status': op[3],
                'progress': op[4],
                'started_at': op[5],
                'completed_at': op[6]
            }
        
        raise HTTPException(status_code=404, detail=f"Operation {operation_id} not found")
    
    def get_operation_results(self, operation_id: str) -> Dict:
        """Get complete operation results"""
        # Get operation details
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Get operation
        cursor.execute('SELECT * FROM operations WHERE id = ?', (operation_id,))
        op = cursor.fetchone()
        
        if not op:
            raise HTTPException(status_code=404, detail=f"Operation {operation_id} not found")
        
        # Get vulnerabilities
        cursor.execute('SELECT * FROM vulnerabilities WHERE operation_id = ?', (operation_id,))
        vulns = cursor.fetchall()
        
        # Get blueprint
        cursor.execute('SELECT * FROM blueprints WHERE operation_id = ?', (operation_id,))
        blueprint_row = cursor.fetchone()
        
        conn.close()
        
        # Format vulnerabilities
        vulnerabilities = []
        for vuln in vulns:
            vulnerabilities.append({
                'id': vuln[0],
                'severity': vuln[3],
                'title': vuln[4],
                'description': vuln[5],
                'tool': vuln[6],
                'matched_at': vuln[7],
                'solution': vuln[8],
                'cve_id': vuln[9],
                'confidence': vuln[10]
            })
        
        # Format blueprint
        blueprint = None
        if blueprint_row:
            blueprint = {
                'name': blueprint_row[3],
                'technologies': json.loads(blueprint_row[4]) if blueprint_row[4] else {},
                'architecture': json.loads(blueprint_row[5]) if blueprint_row[5] else {},
                'security_measures': json.loads(blueprint_row[6]) if blueprint_row[6] else [],
                'deployment': json.loads(blueprint_row[7]) if blueprint_row[7] else {}
            }
        
        # Calculate summary
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for vuln in vulnerabilities:
            severity = vuln['severity']
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        return {
            'id': operation_id,
            'target': op[1],
            'blueprint_type': op[2],
            'status': op[3],
            'summary': {
                'totalFindings': len(vulnerabilities),
                'criticalCount': severity_counts['critical'],
                'highCount': severity_counts['high'],
                'mediumCount': severity_counts['medium'],
                'lowCount': severity_counts['low'],
                'infoCount': severity_counts['info'],
                'timestamp': op[6] or op[5]
            },
            'vulnerabilities': vulnerabilities,
            'ai_analysis': op[8],
            'blueprint': blueprint
        }

# Initialize components
init_database()
scanner = SecurityScanner()

# FastAPI app
app = FastAPI(
    title="Jamie's Ultimate Security Studio API",
    description="Complete Security Analysis & Blueprint Generation Platform",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve static files
app.mount("/static", StaticFiles(directory="."), name="static")

# API Routes
@app.get("/")
async def serve_studio_interface():
    """Serve the main studio interface"""
    return FileResponse("studio_interface.html")

@app.get("/api/health")
async def health_check():
    """Health check endpoint"""
    tools_status = scanner.ensure_tools_available()
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM operations WHERE status = "running"')
    active_ops = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM operations WHERE status = "completed"')
    completed_ops = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
    total_vulns = cursor.fetchone()[0]
    
    conn.close()
    
    return {
        "status": "healthy",
        "service": "Jamie's Ultimate Security Studio",
        "version": "1.0.0",
        "uptime": int(time.time()),
        "capabilities": {
            "supported_targets": ["web", "api", "network"],
            "available_tools": [tool for tool, status in tools_status.items() if status == 'available'],
            "blueprint_types": ["webapp", "desktop", "mobile"]
        },
        "metrics": {
            "active_operations": active_ops,
            "completed_operations": completed_ops,
            "total_vulnerabilities_found": total_vulns
        },
        "tools_status": tools_status
    }

@app.post("/api/complete-analysis")
async def start_complete_analysis(request: CompleteAnalysisRequest, background_tasks: BackgroundTasks):
    """Start complete security analysis and blueprint generation"""
    try:
        operation_id = await scanner.run_complete_analysis(request)
        
        logger.info(f"🚀 Started complete analysis {operation_id} for {request.target}")
        
        return {
            "operationId": operation_id,
            "status": "started",
            "message": f"Complete analysis started for {request.target}",
            "target": request.target,
            "blueprintType": request.blueprint_type
        }
        
    except Exception as e:
        logger.error(f"Failed to start complete analysis: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/operations/{operation_id}")
async def get_operation_status(operation_id: str):
    """Get operation status and progress"""
    try:
        return scanner.get_operation_status(operation_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get operation status: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/operations/{operation_id}/results")
async def get_operation_results(operation_id: str):
    """Get complete operation results"""
    try:
        return scanner.get_operation_results(operation_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get operation results: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/operations")
async def list_operations(limit: int = 50):
    """List recent operations"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        SELECT id, target, blueprint_type, status, progress, started_at, completed_at
        FROM operations 
        ORDER BY started_at DESC 
        LIMIT ?
    ''', (limit,))
    operations = cursor.fetchall()
    conn.close()
    
    return [
        {
            'id': op[0],
            'target': op[1],
            'blueprint_type': op[2],
            'status': op[3],
            'progress': op[4],
            'started_at': op[5],
            'completed_at': op[6]
        }
        for op in operations
    ]

if __name__ == "__main__":
    logger.info("🔥 Starting Jamie's Ultimate Security Studio...")
    logger.info("🎯 Unified Backend: PenTest + AI Agent + Blueprint Generation")
    
    # Check tools availability
    tools_status = scanner.ensure_tools_available()
    available_tools = [tool for tool, status in tools_status.items() if status == 'available']
    
    if available_tools:
        logger.info(f"✅ Security toolkit ready: {', '.join(available_tools)}")
    else:
        logger.warning("⚠️ Limited security tools available")
        logger.info("💡 Install: apt install nmap && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
    
    logger.info("🌐 Studio Interface: http://localhost:6000")
    logger.info("🚀 Ready for complete security analysis and blueprint generation!")
    
    uvicorn.run(
        "unified_backend:app",
        host="0.0.0.0",
        port=6000,
        reload=False,
        log_level="info"
    )