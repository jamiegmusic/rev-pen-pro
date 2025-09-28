"""
AI Code Analyzer - Advanced code pattern recognition and analysis
Part of the Revolutionary Blueprint System
"""

import re
import ast
import json
import hashlib
from typing import Dict, List, Any, Optional
from pathlib import Path
import logging

class AICodeAnalyzer:
    """
    AI-powered code analyzer for pattern recognition and architectural analysis
    """
    
    def __init__(self):
        self.logger = logging.getLogger("AICodeAnalyzer")
        self.pattern_database = self._initialize_pattern_database()
        self.language_parsers = self._initialize_language_parsers()
        
    def _initialize_pattern_database(self) -> Dict[str, Any]:
        """Initialize code pattern recognition database"""
        return {
            "design_patterns": {
                "singleton": [r"class\s+\w+.*:\s*_instance\s*=\s*None", r"def\s+__new__\s*\("],
                "factory": [r"def\s+create_\w+", r"class\s+\w*Factory"],
                "observer": [r"def\s+notify", r"def\s+subscribe", r"def\s+unsubscribe"],
                "mvc": [r"class\s+\w*Controller", r"class\s+\w*Model", r"class\s+\w*View"],
                "repository": [r"class\s+\w*Repository", r"def\s+(save|find|delete)"]
            },
            "architectural_patterns": {
                "microservices": [r"@app\.route", r"flask|fastapi|express", r"docker"],
                "event_driven": [r"on_\w+", r"emit|publish|subscribe", r"event"],
                "cqrs": [r"Command|Query", r"Handler", r"def\s+handle"],
                "clean_architecture": [r"UseCase|Interactor", r"Repository", r"Entity"]
            },
            "security_patterns": {
                "authentication": [r"jwt|token", r"login|auth", r"@requires_auth"],
                "encryption": [r"encrypt|decrypt|hash", r"bcrypt|scrypt", r"secret|key"],
                "validation": [r"validate|sanitize", r"@validator", r"clean_\w+"]
            }
        }
    
    def _initialize_language_parsers(self) -> Dict[str, callable]:
        """Initialize language-specific parsers"""
        return {
            "python": self._parse_python_code,
            "javascript": self._parse_javascript_code,
            "typescript": self._parse_typescript_code,
            "java": self._parse_java_code,
            "go": self._parse_go_code
        }
    
    def analyze_code_patterns(self, source_code: str, language: str = "auto") -> Dict[str, Any]:
        """
        Analyze code for patterns, architecture, and quality metrics
        """
        try:
            if language == "auto":
                language = self._detect_language(source_code)
            
            analysis_results = {
                "language": language,
                "patterns_detected": [],
                "architectural_score": 0,
                "maintainability_score": 0,
                "security_score": 0,
                "complexity_metrics": {},
                "recommendations": []
            }
            
            # Pattern detection
            analysis_results["patterns_detected"] = self._detect_patterns(source_code)
            
            # Calculate scores
            analysis_results["architectural_score"] = self._calculate_architectural_score(analysis_results["patterns_detected"])
            analysis_results["maintainability_score"] = self._calculate_maintainability_score(source_code)
            analysis_results["security_score"] = self._calculate_security_score(source_code)
            
            # Complexity analysis
            analysis_results["complexity_metrics"] = self._analyze_complexity(source_code, language)
            
            # Generate recommendations
            analysis_results["recommendations"] = self._generate_recommendations(analysis_results)
            
            return analysis_results
            
        except Exception as e:
            self.logger.error(f"Code analysis failed: {e}")
            return {"status": "failed", "error": str(e)}
    
    def _detect_language(self, source_code: str) -> str:
        """Auto-detect programming language from source code"""
        language_indicators = {
            "python": [r"def\s+", r"import\s+", r"from\s+\w+\s+import", r"class\s+\w+:"],
            "javascript": [r"function\s+", r"const\s+\w+\s*=", r"require\(", r"module\.exports"],
            "typescript": [r"interface\s+", r"type\s+\w+\s*=", r"import.*from", r"export"],
            "java": [r"public\s+class", r"import\s+java", r"public\s+static\s+void\s+main"],
            "go": [r"func\s+", r"package\s+", r"import\s+\(", r"type\s+\w+\s+struct"]
        }
        
        scores = {}
        for lang, patterns in language_indicators.items():
            score = 0
            for pattern in patterns:
                score += len(re.findall(pattern, source_code, re.IGNORECASE))
            scores[lang] = score
        
        return max(scores, key=scores.get) if scores else "unknown"
    
    def _detect_patterns(self, source_code: str) -> List[Dict[str, Any]]:
        """Detect design and architectural patterns in code"""
        detected_patterns = []
        
        for category, patterns in self.pattern_database.items():
            for pattern_name, regexes in patterns.items():
                confidence = 0
                matches = []
                
                for regex in regexes:
                    pattern_matches = re.findall(regex, source_code, re.IGNORECASE | re.MULTILINE)
                    if pattern_matches:
                        confidence += len(pattern_matches) * 10
                        matches.extend(pattern_matches)
                
                if confidence > 0:
                    detected_patterns.append({
                        "pattern": pattern_name,
                        "category": category,
                        "confidence": min(confidence, 100),
                        "matches": len(matches),
                        "evidence": matches[:5]  # First 5 matches as evidence
                    })
        
        return sorted(detected_patterns, key=lambda x: x["confidence"], reverse=True)
    
    def _calculate_architectural_score(self, patterns: List[Dict[str, Any]]) -> int:
        """Calculate architectural quality score based on detected patterns"""
        score = 50  # Base score
        
        # Bonus for good architectural patterns
        architectural_patterns = [p for p in patterns if p["category"] == "architectural_patterns"]
        score += len(architectural_patterns) * 10
        
        # Bonus for design patterns
        design_patterns = [p for p in patterns if p["category"] == "design_patterns"]
        score += len(design_patterns) * 5
        
        return min(score, 100)
    
    def _calculate_maintainability_score(self, source_code: str) -> int:
        """Calculate code maintainability score"""
        score = 50
        
        # Line count factor
        lines = source_code.count('\n')
        if lines < 100:
            score += 10
        elif lines > 1000:
            score -= 10
        
        # Comment density
        comment_lines = len([line for line in source_code.split('\n') if line.strip().startswith('#') or line.strip().startswith('//')])
        comment_ratio = comment_lines / max(lines, 1)
        score += min(comment_ratio * 100, 20)
        
        # Function/class organization
        functions = len(re.findall(r'def\s+\w+|function\s+\w+', source_code))
        classes = len(re.findall(r'class\s+\w+', source_code))
        if functions > 0 or classes > 0:
            score += 10
        
        return min(score, 100)
    
    def _calculate_security_score(self, source_code: str) -> int:
        """Calculate security score based on security patterns and vulnerabilities"""
        score = 50
        
        # Check for security patterns
        security_patterns = self._detect_security_patterns(source_code)
        score += len(security_patterns) * 5
        
        # Check for potential vulnerabilities
        vulnerabilities = self._detect_security_vulnerabilities(source_code)
        score -= len(vulnerabilities) * 10
        
        return max(min(score, 100), 0)
    
    def _detect_security_patterns(self, source_code: str) -> List[str]:
        """Detect security-related patterns"""
        patterns = []
        
        security_indicators = {
            "input_validation": [r"validate_\w+", r"sanitize", r"clean_\w+"],
            "authentication": [r"authenticate|login|auth", r"jwt|token", r"@login_required"],
            "encryption": [r"encrypt|decrypt|hash", r"bcrypt|scrypt", r"crypto"],
            "authorization": [r"authorize|permission|role", r"@requires_\w+", r"check_permission"]
        }
        
        for pattern_type, regexes in security_indicators.items():
            for regex in regexes:
                if re.search(regex, source_code, re.IGNORECASE):
                    patterns.append(pattern_type)
                    break
        
        return patterns
    
    def _detect_security_vulnerabilities(self, source_code: str) -> List[Dict[str, Any]]:
        """Detect potential security vulnerabilities"""
        vulnerabilities = []
        
        vulnerability_patterns = {
            "sql_injection": [r"SELECT.*\+.*", r"query.*%.*", r"execute.*format"],
            "xss": [r"innerHTML.*\+", r"document\.write.*\+", r"eval\("],
            "hardcoded_secrets": [r"password\s*=\s*['\"][^'\"]+['\"]", r"api_key\s*=\s*['\"][^'\"]+['\"]"],
            "weak_crypto": [r"md5|sha1", r"DES|RC4", r"random\(\)"]
        }
        
        for vuln_type, patterns in vulnerability_patterns.items():
            for pattern in patterns:
                matches = re.findall(pattern, source_code, re.IGNORECASE)
                if matches:
                    vulnerabilities.append({
                        "type": vuln_type,
                        "severity": "medium",
                        "matches": len(matches),
                        "evidence": matches[:3]
                    })
        
        return vulnerabilities
    
    def _analyze_complexity(self, source_code: str, language: str) -> Dict[str, Any]:
        """Analyze code complexity metrics"""
        metrics = {
            "cyclomatic_complexity": 1,  # Base complexity
            "nesting_depth": 0,
            "function_count": 0,
            "class_count": 0,
            "lines_of_code": source_code.count('\n')
        }
        
        # Count functions and classes
        metrics["function_count"] = len(re.findall(r'def\s+\w+|function\s+\w+', source_code))
        metrics["class_count"] = len(re.findall(r'class\s+\w+', source_code))
        
        # Simple cyclomatic complexity estimation
        decision_points = len(re.findall(r'if\s+|elif\s+|else:|for\s+|while\s+|try:|except:|case\s+', source_code))
        metrics["cyclomatic_complexity"] = max(1, decision_points)
        
        # Estimate nesting depth
        lines = source_code.split('\n')
        max_indent = 0
        for line in lines:
            if line.strip():
                indent = len(line) - len(line.lstrip())
                max_indent = max(max_indent, indent // 4)  # Assuming 4-space indentation
        metrics["nesting_depth"] = max_indent
        
        return metrics
    
    def _generate_recommendations(self, analysis_results: Dict[str, Any]) -> List[str]:
        """Generate code improvement recommendations"""
        recommendations = []
        
        # Architectural recommendations
        if analysis_results["architectural_score"] < 70:
            recommendations.append("Consider implementing more architectural patterns for better code organization")
        
        # Maintainability recommendations
        if analysis_results["maintainability_score"] < 70:
            recommendations.append("Improve code documentation and reduce complexity for better maintainability")
        
        # Security recommendations
        if analysis_results["security_score"] < 70:
            recommendations.append("Implement additional security measures and fix identified vulnerabilities")
        
        # Complexity recommendations
        complexity = analysis_results["complexity_metrics"]
        if complexity.get("cyclomatic_complexity", 0) > 10:
            recommendations.append("Reduce cyclomatic complexity by breaking down complex functions")
        
        if complexity.get("nesting_depth", 0) > 5:
            recommendations.append("Reduce nesting depth for better code readability")
        
        return recommendations
    
    # Language-specific parsers (stubs for now)
    def _parse_python_code(self, source_code: str) -> Dict[str, Any]:
        """Parse Python code for detailed analysis"""
        try:
            tree = ast.parse(source_code)
            return {"ast_nodes": len(list(ast.walk(tree)))}
        except:
            return {"parse_error": True}
    
    def _parse_javascript_code(self, source_code: str) -> Dict[str, Any]:
        """Parse JavaScript code for detailed analysis"""
        return {"language": "javascript", "parsed": True}
    
    def _parse_typescript_code(self, source_code: str) -> Dict[str, Any]:
        """Parse TypeScript code for detailed analysis"""
        return {"language": "typescript", "parsed": True}
    
    def _parse_java_code(self, source_code: str) -> Dict[str, Any]:
        """Parse Java code for detailed analysis"""
        return {"language": "java", "parsed": True}
    
    def _parse_go_code(self, source_code: str) -> Dict[str, Any]:
        """Parse Go code for detailed analysis"""
        return {"language": "go", "parsed": True}