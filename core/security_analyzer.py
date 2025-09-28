"""
Security Analyzer - Comprehensive security analysis and threat detection
Part of the Revolutionary Blueprint System
"""

import os
import re
import json
import hashlib
import subprocess
from typing import Dict, List, Any, Optional
from pathlib import Path
import logging
import asyncio

class SecurityAnalyzer:
    """
    Comprehensive security analyzer for vulnerability detection and threat assessment
    """
    
    def __init__(self):
        self.logger = logging.getLogger("SecurityAnalyzer")
        self.vulnerability_database = self._initialize_vulnerability_database()
        self.security_rules = self._initialize_security_rules()
        
    def _initialize_vulnerability_database(self) -> Dict[str, Any]:
        """Initialize vulnerability pattern database"""
        return {
            "injection_attacks": {
                "sql_injection": [
                    r"SELECT.*\+.*",
                    r"INSERT.*\+.*",
                    r"UPDATE.*\+.*",
                    r"DELETE.*\+.*",
                    r"UNION.*SELECT",
                    r"OR.*1=1"
                ],
                "command_injection": [
                    r"system\(.*\+",
                    r"exec\(.*\+",
                    r"eval\(.*\+",
                    r"subprocess\..*shell=True"
                ],
                "ldap_injection": [
                    r"ldap.*\+.*",
                    r"search_s.*\+.*"
                ]
            },
            "xss_vulnerabilities": {
                "stored_xss": [
                    r"innerHTML.*=.*",
                    r"document\.write.*\+",
                    r"outerHTML.*=.*"
                ],
                "reflected_xss": [
                    r"echo.*\$_GET",
                    r"print.*request\.",
                    r"response\.write.*request"
                ]
            },
            "authentication_issues": {
                "weak_passwords": [
                    r"password.*=.*['\"]123",
                    r"password.*=.*['\"]admin",
                    r"password.*=.*['\"]password"
                ],
                "hardcoded_credentials": [
                    r"username.*=.*['\"][^'\"]+['\"]",
                    r"password.*=.*['\"][^'\"]+['\"]",
                    r"api_key.*=.*['\"][^'\"]+['\"]"
                ],
                "insecure_auth": [
                    r"md5.*password",
                    r"sha1.*password",
                    r"base64.*password"
                ]
            },
            "authorization_issues": {
                "missing_access_control": [
                    r"@app\.route.*methods=.*POST.*",
                    r"def.*admin.*\(\):",
                    r"if.*not.*authenticated"
                ],
                "privilege_escalation": [
                    r"sudo.*\+",
                    r"chmod.*777",
                    r"setuid"
                ]
            },
            "cryptographic_issues": {
                "weak_crypto": [
                    r"DES|RC4|MD5|SHA1",
                    r"crypto\..*MD5",
                    r"hashlib\.md5",
                    r"random\(\)"
                ],
                "insecure_random": [
                    r"Math\.random",
                    r"random\.random",
                    r"rand\(\)"
                ]
            },
            "information_disclosure": {
                "sensitive_data": [
                    r"credit.*card|ssn|social.*security",
                    r"password|secret|key|token",
                    r"private.*key|certificate"
                ],
                "error_disclosure": [
                    r"Exception.*print",
                    r"traceback\.print",
                    r"console\.log.*error"
                ]
            }
        }
    
    def _initialize_security_rules(self) -> Dict[str, Any]:
        """Initialize security scanning rules"""
        return {
            "file_permissions": {
                "world_writable": ["777", "666", "755"],
                "executable_uploads": [".php", ".jsp", ".asp", ".exe", ".sh"]
            },
            "network_security": {
                "insecure_protocols": ["http://", "ftp://", "telnet://"],
                "weak_ssl": ["SSLv2", "SSLv3", "TLSv1.0"]
            },
            "code_quality": {
                "dangerous_functions": ["eval", "exec", "system", "shell_exec"],
                "deprecated_features": ["mysql_", "mcrypt_", "split"]
            }
        }
    
    async def comprehensive_security_scan(self, target_path: str) -> Dict[str, Any]:
        """
        Perform comprehensive security analysis of target directory/files
        """
        try:
            scan_results = {
                "target": target_path,
                "scan_type": "comprehensive",
                "vulnerabilities": [],
                "security_score": 100,
                "risk_level": "low",
                "recommendations": [],
                "compliance": {},
                "threat_model": {}
            }
            
            target = Path(target_path)
            
            if target.is_file():
                # Single file analysis
                scan_results.update(await self._scan_file(target))
            elif target.is_dir():
                # Directory analysis
                scan_results.update(await self._scan_directory(target))
            else:
                raise ValueError(f"Invalid target: {target_path}")
            
            # Calculate overall security score
            scan_results["security_score"] = self._calculate_security_score(scan_results["vulnerabilities"])
            scan_results["risk_level"] = self._determine_risk_level(scan_results["security_score"])
            
            # Generate recommendations
            scan_results["recommendations"] = self._generate_security_recommendations(scan_results)
            
            # Compliance assessment
            scan_results["compliance"] = await self._assess_compliance(scan_results)
            
            # Threat modeling
            scan_results["threat_model"] = await self._generate_threat_model(scan_results)
            
            return scan_results
            
        except Exception as e:
            self.logger.error(f"Security scan failed: {e}")
            return {"status": "failed", "error": str(e)}
    
    async def _scan_file(self, file_path: Path) -> Dict[str, Any]:
        """Scan individual file for security vulnerabilities"""
        vulnerabilities = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Check for vulnerability patterns
            for category, subcategories in self.vulnerability_database.items():
                for vuln_type, patterns in subcategories.items():
                    for pattern in patterns:
                        matches = re.findall(pattern, content, re.IGNORECASE | re.MULTILINE)
                        if matches:
                            vulnerabilities.append({
                                "type": vuln_type,
                                "category": category,
                                "severity": self._get_vulnerability_severity(vuln_type),
                                "file": str(file_path),
                                "matches": len(matches),
                                "evidence": matches[:3],  # First 3 matches
                                "line_numbers": self._get_line_numbers(content, pattern)
                            })
            
            return {"vulnerabilities": vulnerabilities}
            
        except Exception as e:
            self.logger.error(f"File scan failed for {file_path}: {e}")
            return {"vulnerabilities": []}
    
    async def _scan_directory(self, dir_path: Path) -> Dict[str, Any]:
        """Scan entire directory for security vulnerabilities"""
        all_vulnerabilities = []
        file_count = 0
        
        # Scan all files in directory
        for file_path in dir_path.rglob("*"):
            if file_path.is_file() and self._is_scannable_file(file_path):
                file_result = await self._scan_file(file_path)
                all_vulnerabilities.extend(file_result.get("vulnerabilities", []))
                file_count += 1
        
        # Check directory permissions
        permission_issues = self._check_directory_permissions(dir_path)
        all_vulnerabilities.extend(permission_issues)
        
        return {
            "vulnerabilities": all_vulnerabilities,
            "files_scanned": file_count
        }
    
    def _is_scannable_file(self, file_path: Path) -> bool:
        """Determine if file should be scanned"""
        scannable_extensions = {
            '.py', '.js', '.ts', '.php', '.java', '.go', '.rb', '.cs', '.cpp', '.c',
            '.html', '.htm', '.xml', '.json', '.yaml', '.yml', '.sql', '.sh', '.bash'
        }
        return file_path.suffix.lower() in scannable_extensions
    
    def _get_vulnerability_severity(self, vuln_type: str) -> str:
        """Get severity level for vulnerability type"""
        high_severity = [
            "sql_injection", "command_injection", "stored_xss", "privilege_escalation",
            "hardcoded_credentials", "weak_crypto"
        ]
        
        medium_severity = [
            "reflected_xss", "weak_passwords", "insecure_auth", "missing_access_control",
            "insecure_random", "error_disclosure"
        ]
        
        if vuln_type in high_severity:
            return "HIGH"
        elif vuln_type in medium_severity:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_line_numbers(self, content: str, pattern: str) -> List[int]:
        """Get line numbers where pattern matches occur"""
        lines = content.split('\n')
        line_numbers = []
        
        for i, line in enumerate(lines, 1):
            if re.search(pattern, line, re.IGNORECASE):
                line_numbers.append(i)
        
        return line_numbers[:5]  # Return first 5 line numbers
    
    def _check_directory_permissions(self, dir_path: Path) -> List[Dict[str, Any]]:
        """Check for insecure directory/file permissions"""
        permission_issues = []
        
        try:
            # Check directory permissions (Unix-like systems)
            if hasattr(os, 'stat'):
                for item in dir_path.rglob("*"):
                    if item.is_file():
                        stat_info = item.stat()
                        # Check for world-writable files
                        if stat_info.st_mode & 0o002:
                            permission_issues.append({
                                "type": "world_writable_file",
                                "category": "file_permissions",
                                "severity": "MEDIUM",
                                "file": str(item),
                                "description": "File is world-writable"
                            })
        except Exception as e:
            self.logger.warning(f"Permission check failed: {e}")
        
        return permission_issues
    
    def _calculate_security_score(self, vulnerabilities: List[Dict[str, Any]]) -> int:
        """Calculate overall security score"""
        base_score = 100
        
        for vuln in vulnerabilities:
            if vuln["severity"] == "HIGH":
                base_score -= 15
            elif vuln["severity"] == "MEDIUM":
                base_score -= 8
            elif vuln["severity"] == "LOW":
                base_score -= 3
        
        return max(base_score, 0)
    
    def _determine_risk_level(self, security_score: int) -> str:
        """Determine risk level based on security score"""
        if security_score >= 80:
            return "low"
        elif security_score >= 60:
            return "medium"
        elif security_score >= 40:
            return "high"
        else:
            return "critical"
    
    def _generate_security_recommendations(self, scan_results: Dict[str, Any]) -> List[str]:
        """Generate security improvement recommendations"""
        recommendations = []
        vulnerabilities = scan_results.get("vulnerabilities", [])
        
        # Categorize vulnerabilities
        vuln_categories = {}
        for vuln in vulnerabilities:
            category = vuln.get("category", "other")
            if category not in vuln_categories:
                vuln_categories[category] = []
            vuln_categories[category].append(vuln)
        
        # Generate category-specific recommendations
        if "injection_attacks" in vuln_categories:
            recommendations.append("Implement input validation and parameterized queries to prevent injection attacks")
        
        if "xss_vulnerabilities" in vuln_categories:
            recommendations.append("Sanitize all user inputs and implement Content Security Policy (CSP)")
        
        if "authentication_issues" in vuln_categories:
            recommendations.append("Strengthen authentication mechanisms and remove hardcoded credentials")
        
        if "cryptographic_issues" in vuln_categories:
            recommendations.append("Upgrade to strong cryptographic algorithms and secure random number generation")
        
        # General recommendations based on security score
        security_score = scan_results.get("security_score", 100)
        if security_score < 70:
            recommendations.append("Conduct regular security code reviews and implement secure coding practices")
            recommendations.append("Set up automated security testing in your CI/CD pipeline")
        
        return recommendations
    
    async def _assess_compliance(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Assess compliance with security standards"""
        compliance = {
            "owasp_top_10": self._check_owasp_compliance(scan_results),
            "pci_dss": self._check_pci_compliance(scan_results),
            "gdpr": self._check_gdpr_compliance(scan_results),
            "hipaa": self._check_hipaa_compliance(scan_results)
        }
        
        return compliance
    
    def _check_owasp_compliance(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Check OWASP Top 10 compliance"""
        vulnerabilities = scan_results.get("vulnerabilities", [])
        owasp_issues = []
        
        for vuln in vulnerabilities:
            if vuln.get("type") in ["sql_injection", "command_injection"]:
                owasp_issues.append("A03:2021 – Injection")
            elif vuln.get("type") in ["weak_passwords", "hardcoded_credentials"]:
                owasp_issues.append("A07:2021 – Identification and Authentication Failures")
            elif vuln.get("type") in ["stored_xss", "reflected_xss"]:
                owasp_issues.append("A03:2021 – Injection")
        
        return {
            "compliant": len(owasp_issues) == 0,
            "issues": list(set(owasp_issues)),
            "score": max(100 - len(owasp_issues) * 10, 0)
        }
    
    def _check_pci_compliance(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Check PCI DSS compliance"""
        # Simplified PCI compliance check
        vulnerabilities = scan_results.get("vulnerabilities", [])
        pci_issues = []
        
        for vuln in vulnerabilities:
            if vuln.get("type") in ["weak_crypto", "hardcoded_credentials"]:
                pci_issues.append("Encryption requirements not met")
        
        return {
            "compliant": len(pci_issues) == 0,
            "issues": pci_issues,
            "score": max(100 - len(pci_issues) * 15, 0)
        }
    
    def _check_gdpr_compliance(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Check GDPR compliance"""
        vulnerabilities = scan_results.get("vulnerabilities", [])
        gdpr_issues = []
        
        for vuln in vulnerabilities:
            if "sensitive_data" in vuln.get("type", ""):
                gdpr_issues.append("Potential personal data exposure")
        
        return {
            "compliant": len(gdpr_issues) == 0,
            "issues": gdpr_issues,
            "score": max(100 - len(gdpr_issues) * 20, 0)
        }
    
    def _check_hipaa_compliance(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Check HIPAA compliance"""
        vulnerabilities = scan_results.get("vulnerabilities", [])
        hipaa_issues = []
        
        for vuln in vulnerabilities:
            if vuln.get("severity") == "HIGH":
                hipaa_issues.append("High severity vulnerability affects PHI security")
        
        return {
            "compliant": len(hipaa_issues) == 0,
            "issues": hipaa_issues,
            "score": max(100 - len(hipaa_issues) * 25, 0)
        }
    
    async def _generate_threat_model(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate threat model based on scan results"""
        vulnerabilities = scan_results.get("vulnerabilities", [])
        
        # Identify attack vectors
        attack_vectors = []
        if any("injection" in v.get("type", "") for v in vulnerabilities):
            attack_vectors.append("Code Injection")
        if any("xss" in v.get("type", "") for v in vulnerabilities):
            attack_vectors.append("Cross-Site Scripting")
        if any("auth" in v.get("type", "") for v in vulnerabilities):
            attack_vectors.append("Authentication Bypass")
        
        # Threat assessment
        threat_level = "HIGH" if scan_results.get("security_score", 100) < 60 else "MEDIUM" if scan_results.get("security_score", 100) < 80 else "LOW"
        
        return {
            "threat_level": threat_level,
            "attack_vectors": attack_vectors,
            "assets_at_risk": ["User data", "Application functionality", "System integrity"],
            "threat_actors": ["External attackers", "Malicious insiders", "Script kiddies"],
            "mitigation_priority": "HIGH" if threat_level == "HIGH" else "MEDIUM"
        }