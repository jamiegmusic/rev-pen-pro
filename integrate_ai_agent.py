#!/usr/bin/env python3
"""
Integration Script for AI Security Agent with ProPentestKit
Seamlessly integrates the Elite AI Security Agent into existing pentest workflows
"""

import os
import sys
import json
import asyncio
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

# Add core modules to path
sys.path.insert(0, str(Path(__file__).parent / "core"))

try:
    from ai_security_agent import EliteSecurityAgent
    from deep_scanner import DeepScanner, DeepScanResult
except ImportError as e:
    print(f"❌ Error importing core modules: {e}")
    print("Make sure all core modules are properly installed")
    sys.exit(1)

class ProPentestAIIntegration:
    """Integration layer between ProPentestKit and AI Security Agent"""
    
    def __init__(self, config_path: str = "config/ai_agent_config.json"):
        self.config_path = config_path
        self.config = self._load_config()
        
        # Initialize AI Security Agent
        self.ai_agent = EliteSecurityAgent(
            name=self.config.get("agent_name", "ProPentestAI"),
            api_key=self.config.get("openai_api_key")
        )
        
        # Initialize Deep Scanner for enhanced capabilities
        self.deep_scanner = DeepScanner()
        
        # Integration settings
        self.output_dir = Path(self.config.get("output_directory", "reports"))
        self.output_dir.mkdir(exist_ok=True)
        
        print(f"🤖 ProPentest AI Integration initialized")
        print(f"🔥 Agent: {self.ai_agent.name}")
        print(f"📁 Output Directory: {self.output_dir}")
    
    def _load_config(self) -> Dict:
        """Load configuration with defaults"""
        default_config = {
            "agent_name": "ProPentestAI",
            "output_directory": "reports",
            "auto_analysis": True,
            "generate_reports": True,
            "threat_intelligence": True,
            "code_analysis": True,
            "vulnerability_scoring": True,
            "executive_summary": True
        }
        
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    user_config = json.load(f)
                    default_config.update(user_config)
        except Exception as e:
            print(f"⚠️ Warning: Could not load config ({e}), using defaults")
        
        return default_config
    
    async def analyze_nmap_results(self, nmap_file: str, target: str = None) -> Dict:
        """Analyze Nmap scan results with AI intelligence"""
        print(f"\n🔍 AI Analysis of Nmap Results: {nmap_file}")
        
        # Parse Nmap results
        scan_data = self._parse_nmap_results(nmap_file)
        
        if not scan_data:
            return {"error": "Failed to parse Nmap results"}
        
        # Enhanced target detection
        if not target:
            target = scan_data.get("target", "unknown")
        
        print(f"🎯 Target: {target}")
        print(f"📊 Open Ports: {len(scan_data.get('open_ports', []))}")
        print(f"🔧 Services: {len(scan_data.get('services', {}))}")
        
        # Run AI analysis
        ai_analysis = await self.ai_agent.analyze_security(
            target=target,
            scan_data=scan_data,
            analysis_type="comprehensive"
        )
        
        # Generate integrated report
        report = await self._generate_integrated_report(ai_analysis, scan_data, "nmap")
        
        return {
            "ai_analysis": ai_analysis,
            "scan_data": scan_data,
            "report": report,
            "success": ai_analysis.get("success", False)
        }
    
    async def analyze_nikto_results(self, nikto_file: str, target: str = None) -> Dict:
        """Analyze Nikto scan results with AI intelligence"""
        print(f"\n🕷️ AI Analysis of Nikto Results: {nikto_file}")
        
        # Parse Nikto results
        scan_data = self._parse_nikto_results(nikto_file)
        
        if not scan_data:
            return {"error": "Failed to parse Nikto results"}
        
        if not target:
            target = scan_data.get("target", "unknown")
        
        print(f"🎯 Target: {target}")
        print(f"⚠️ Vulnerabilities: {len(scan_data.get('vulnerabilities', []))}")
        
        # Run AI analysis focused on web vulnerabilities
        ai_analysis = await self.ai_agent.analyze_security(
            target=target,
            scan_data=scan_data,
            analysis_type="vulnerability"
        )
        
        report = await self._generate_integrated_report(ai_analysis, scan_data, "nikto")
        
        return {
            "ai_analysis": ai_analysis,
            "scan_data": scan_data,
            "report": report,
            "success": ai_analysis.get("success", False)
        }
    
    async def analyze_gobuster_results(self, gobuster_file: str, target: str = None) -> Dict:
        """Analyze Gobuster directory brute-force results"""
        print(f"\n📁 AI Analysis of Gobuster Results: {gobuster_file}")
        
        # Parse Gobuster results
        scan_data = self._parse_gobuster_results(gobuster_file)
        
        if not scan_data:
            return {"error": "Failed to parse Gobuster results"}
        
        if not target:
            target = scan_data.get("target", "unknown")
        
        print(f"🎯 Target: {target}")
        print(f"📂 Directories Found: {len(scan_data.get('directories', []))}")
        
        # AI analysis for directory enumeration findings
        ai_analysis = await self.ai_agent.analyze_security(
            target=target,
            scan_data=scan_data,
            analysis_type="threat"
        )
        
        report = await self._generate_integrated_report(ai_analysis, scan_data, "gobuster")
        
        return {
            "ai_analysis": ai_analysis,
            "scan_data": scan_data,
            "report": report,
            "success": ai_analysis.get("success", False)
        }
    
    async def deep_scan_with_ai(self, target: str, scan_type: str = "auto") -> Dict:
        """Perform deep scan with integrated AI analysis"""
        print(f"\n🚀 Deep Scan with AI Analysis")
        print(f"🎯 Target: {target}")
        print(f"📋 Scan Type: {scan_type}")
        
        # Perform deep scan
        try:
            deep_scan_result = await self.deep_scanner.scan_target(
                target=target,
                scan_type=scan_type,
                progress_callback=self._progress_callback
            )
            
            if not deep_scan_result.success:
                return {"error": f"Deep scan failed: {deep_scan_result.error}"}
            
            # Convert deep scan result to format compatible with AI agent
            scan_data = self._convert_deep_scan_data(deep_scan_result)
            
            # Run comprehensive AI analysis
            ai_analysis = await self.ai_agent.analyze_security(
                target=target,
                scan_data=scan_data,
                analysis_type="comprehensive"
            )
            
            # Generate comprehensive report
            report = await self._generate_integrated_report(ai_analysis, scan_data, "deep_scan")
            
            return {
                "deep_scan_result": deep_scan_result,
                "ai_analysis": ai_analysis,
                "scan_data": scan_data,
                "report": report,
                "success": True
            }
            
        except Exception as e:
            return {"error": f"Deep scan with AI failed: {str(e)}", "success": False}
    
    async def analyze_custom_data(self, custom_data: Dict, target: str, analysis_type: str = "comprehensive") -> Dict:
        """Analyze custom security data with AI"""
        print(f"\n🔬 Custom AI Analysis")
        print(f"🎯 Target: {target}")
        print(f"📋 Analysis Type: {analysis_type}")
        
        # Run AI analysis on custom data
        ai_analysis = await self.ai_agent.analyze_security(
            target=target,
            scan_data=custom_data,
            analysis_type=analysis_type
        )
        
        # Generate report
        report = await self._generate_integrated_report(ai_analysis, custom_data, "custom")
        
        return {
            "ai_analysis": ai_analysis,
            "scan_data": custom_data,
            "report": report,
            "success": ai_analysis.get("success", False)
        }
    
    def _parse_nmap_results(self, nmap_file: str) -> Dict:
        """Parse Nmap scan results into structured data"""
        try:
            with open(nmap_file, 'r') as f:
                content = f.read()
            
            # Extract basic information (simplified parsing)
            scan_data = {
                "target": "unknown",
                "open_ports": [],
                "services": {},
                "vulnerabilities": [],
                "system_info": {}
            }
            
            # Parse ports and services (basic implementation)
            import re
            
            # Find open ports
            port_pattern = r'(\d+)/tcp\s+open\s+(\w+)'
            matches = re.findall(port_pattern, content)
            
            for port, service in matches:
                port_num = int(port)
                scan_data["open_ports"].append(port_num)
                scan_data["services"][port] = service
            
            # Extract target IP/hostname
            target_pattern = r'Nmap scan report for (.+)'
            target_match = re.search(target_pattern, content)
            if target_match:
                scan_data["target"] = target_match.group(1).strip()
            
            # Extract OS information
            os_pattern = r'OS details: (.+)'
            os_match = re.search(os_pattern, content)
            if os_match:
                scan_data["system_info"]["os"] = os_match.group(1).strip()
            
            return scan_data
            
        except Exception as e:
            print(f"❌ Error parsing Nmap results: {e}")
            return None
    
    def _parse_nikto_results(self, nikto_file: str) -> Dict:
        """Parse Nikto scan results into structured data"""
        try:
            with open(nikto_file, 'r') as f:
                content = f.read()
            
            scan_data = {
                "target": "unknown",
                "vulnerabilities": [],
                "web_server": "unknown",
                "open_ports": [80, 443]  # Default web ports
            }
            
            # Parse vulnerabilities (basic implementation)
            lines = content.split('\n')
            for line in lines:
                if '+ ' in line and any(keyword in line.lower() for keyword in ['cgi', 'admin', 'config', 'backup']):
                    vuln = {
                        "description": line.strip(),
                        "severity": "medium",  # Default severity
                        "type": "web_vulnerability"
                    }
                    scan_data["vulnerabilities"].append(vuln)
            
            # Extract target
            import re
            target_pattern = r'Testing: (.+)'
            target_match = re.search(target_pattern, content)
            if target_match:
                scan_data["target"] = target_match.group(1).strip()
            
            return scan_data
            
        except Exception as e:
            print(f"❌ Error parsing Nikto results: {e}")
            return None
    
    def _parse_gobuster_results(self, gobuster_file: str) -> Dict:
        """Parse Gobuster results into structured data"""
        try:
            with open(gobuster_file, 'r') as f:
                lines = f.readlines()
            
            scan_data = {
                "target": "unknown",
                "directories": [],
                "status_codes": {},
                "vulnerabilities": []
            }
            
            for line in lines:
                line = line.strip()
                if line.startswith('/') or line.startswith('http'):
                    # Parse directory findings
                    parts = line.split()
                    if len(parts) >= 2:
                        path = parts[0]
                        status_code = parts[1] if parts[1].isdigit() else "200"
                        
                        scan_data["directories"].append({
                            "path": path,
                            "status_code": status_code,
                            "size": parts[2] if len(parts) > 2 else "unknown"
                        })
                        
                        # Count status codes
                        scan_data["status_codes"][status_code] = scan_data["status_codes"].get(status_code, 0) + 1
            
            # Generate potential vulnerabilities based on findings
            sensitive_dirs = ['/admin', '/config', '/backup', '/test', '/dev']
            for directory in scan_data["directories"]:
                if any(sensitive in directory["path"].lower() for sensitive in sensitive_dirs):
                    vuln = {
                        "description": f"Sensitive directory exposed: {directory['path']}",
                        "severity": "medium",
                        "type": "information_disclosure"
                    }
                    scan_data["vulnerabilities"].append(vuln)
            
            return scan_data
            
        except Exception as e:
            print(f"❌ Error parsing Gobuster results: {e}")
            return None
    
    def _convert_deep_scan_data(self, deep_scan_result: DeepScanResult) -> Dict:
        """Convert DeepScanResult to format compatible with AI agent"""
        scan_data = {
            "target": deep_scan_result.target,
            "vulnerabilities": [],
            "open_ports": [],
            "services": {},
            "system_info": deep_scan_result.metadata,
            "assets": deep_scan_result.assets,
            "apis": deep_scan_result.apis if hasattr(deep_scan_result, 'apis') else [],
            "technologies": deep_scan_result.technologies if hasattr(deep_scan_result, 'technologies') else []
        }
        
        # Convert analysis results to vulnerabilities
        for category, results in deep_scan_result.analysis_results.items():
            if isinstance(results, list):
                for result in results:
                    if isinstance(result, dict) and result.get("severity"):
                        vuln = {
                            "description": result.get("description", f"{category} finding"),
                            "severity": result.get("severity", "medium"),
                            "type": category,
                            "details": result
                        }
                        scan_data["vulnerabilities"].append(vuln)
        
        return scan_data
    
    def _progress_callback(self, progress: float, message: str = ""):
        """Progress callback for scans"""
        print(f"\r🔄 Progress: {progress:.1%} {message}", end="", flush=True)
        if progress >= 1.0:
            print()  # New line when complete
    
    async def _generate_integrated_report(self, ai_analysis: Dict, scan_data: Dict, scan_type: str) -> Dict:
        """Generate comprehensive integrated report"""
        if not ai_analysis.get("success"):
            return {"error": "AI analysis failed, cannot generate report"}
        
        report = {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "target": ai_analysis.get("target", "unknown"),
                "scan_type": scan_type,
                "agent": self.ai_agent.name,
                "intelligence_level": 10
            },
            "executive_summary": ai_analysis.get("executive_summary", {}),
            "ai_recommendations": ai_analysis.get("ai_recommendations", {}),
            "detailed_analysis": ai_analysis.get("results", {}),
            "raw_scan_data": scan_data,
            "report_sections": []
        }
        
        # Generate report sections
        if self.config.get("generate_reports", True):
            report["report_sections"] = await self._generate_report_sections(ai_analysis, scan_data, scan_type)
        
        # Save report if configured
        if self.config.get("auto_save_reports", True):
            await self._save_report(report)
        
        return report
    
    async def _generate_report_sections(self, ai_analysis: Dict, scan_data: Dict, scan_type: str) -> List[Dict]:
        """Generate detailed report sections"""
        sections = []
        
        # Executive Summary Section
        sections.append({
            "title": "Executive Summary",
            "type": "executive",
            "content": ai_analysis.get("executive_summary", {}),
            "priority": 1
        })
        
        # AI Recommendations Section
        if ai_analysis.get("ai_recommendations"):
            sections.append({
                "title": "AI-Powered Recommendations",
                "type": "recommendations",
                "content": ai_analysis["ai_recommendations"],
                "priority": 2
            })
        
        # Vulnerability Analysis Section
        if "vulnerability_analysis" in ai_analysis.get("results", {}):
            sections.append({
                "title": "Vulnerability Analysis",
                "type": "vulnerabilities",
                "content": ai_analysis["results"]["vulnerability_analysis"],
                "priority": 3
            })
        
        # Threat Modeling Section
        if "threat_modeling" in ai_analysis.get("results", {}):
            sections.append({
                "title": "Threat Modeling",
                "type": "threats",
                "content": ai_analysis["results"]["threat_modeling"],
                "priority": 4
            })
        
        # Technical Details Section
        sections.append({
            "title": "Technical Scan Results",
            "type": "technical",
            "content": scan_data,
            "priority": 5
        })
        
        return sections
    
    async def _save_report(self, report: Dict):
        """Save report to file"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = report["metadata"]["target"].replace(".", "_").replace(":", "_")
        scan_type = report["metadata"]["scan_type"]
        
        # JSON report
        json_filename = f"{target}_{scan_type}_{timestamp}_ai_report.json"
        json_path = self.output_dir / json_filename
        
        try:
            with open(json_path, 'w') as f:
                json.dump(report, f, indent=2, default=str)
            print(f"💾 Report saved: {json_path}")
            
            # Generate HTML report if configured
            if self.config.get("generate_html_reports", True):
                html_path = await self._generate_html_report(report, target, scan_type, timestamp)
                if html_path:
                    print(f"🌐 HTML Report: {html_path}")
                    
        except Exception as e:
            print(f"❌ Error saving report: {e}")
    
    async def _generate_html_report(self, report: Dict, target: str, scan_type: str, timestamp: str) -> Optional[str]:
        """Generate HTML report"""
        try:
            html_filename = f"{target}_{scan_type}_{timestamp}_ai_report.html"
            html_path = self.output_dir / html_filename
            
            # Basic HTML template (can be enhanced with proper templating)
            html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>AI Security Analysis Report - {target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; margin-bottom: 20px; }}
        .section {{ margin-bottom: 30px; border: 1px solid #ddd; padding: 20px; }}
        .critical {{ background-color: #ffebee; border-left: 5px solid #f44336; }}
        .high {{ background-color: #fff3e0; border-left: 5px solid #ff9800; }}
        .medium {{ background-color: #f3e5f5; border-left: 5px solid #9c27b0; }}
        .recommendations {{ background-color: #e8f5e8; border-left: 5px solid #4caf50; }}
        pre {{ background-color: #f5f5f5; padding: 10px; overflow-x: auto; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🤖 AI Security Analysis Report</h1>
        <p><strong>Target:</strong> {target}</p>
        <p><strong>Generated:</strong> {report['metadata']['generated_at']}</p>
        <p><strong>Agent:</strong> {report['metadata']['agent']}</p>
        <p><strong>Intelligence Level:</strong> {report['metadata']['intelligence_level']}/10</p>
    </div>
    
    <div class="section recommendations">
        <h2>📊 Executive Summary</h2>
        <p><strong>Overall Security Score:</strong> {report['executive_summary'].get('overall_security_score', 'N/A')}/100</p>
        <p><strong>Critical Issues:</strong> {report['executive_summary'].get('critical_issues_count', 'N/A')}</p>
        <p><strong>Risk Level:</strong> {report['executive_summary'].get('risk_level', 'N/A').upper()}</p>
    </div>
    
    <div class="section critical">
        <h2>🚨 AI Recommendations</h2>
        <h3>Immediate Actions:</h3>
        <ul>
        {''.join([f'<li>{action}</li>' for action in report['ai_recommendations'].get('immediate_actions', [])])}
        </ul>
        <p><strong>AI Confidence:</strong> {report['ai_recommendations'].get('ai_confidence', 0):.0%}</p>
    </div>
    
    <div class="section">
        <h2>🔬 Technical Analysis</h2>
        <pre>{json.dumps(report['detailed_analysis'], indent=2)}</pre>
    </div>
    
    <div class="section">
        <h2>📋 Raw Scan Data</h2>
        <pre>{json.dumps(report['raw_scan_data'], indent=2)}</pre>
    </div>
    
    <footer style="text-align: center; margin-top: 40px; color: #666;">
        <p>Generated by ProPentestKit AI Integration v1.0</p>
    </footer>
</body>
</html>
            """
            
            with open(html_path, 'w') as f:
                f.write(html_content)
            
            return str(html_path)
            
        except Exception as e:
            print(f"❌ Error generating HTML report: {e}")
            return None
    
    def get_agent_status(self) -> Dict:
        """Get integration and agent status"""
        return {
            "integration_status": "active",
            "ai_agent": self.ai_agent.get_agent_status(),
            "deep_scanner": "available",
            "config": self.config,
            "output_directory": str(self.output_dir),
            "capabilities": [
                "Nmap Analysis Integration",
                "Nikto Analysis Integration", 
                "Gobuster Analysis Integration",
                "Deep Scanning with AI",
                "Custom Data Analysis",
                "Automated Report Generation",
                "HTML/JSON Report Export",
                "Executive Summary Generation"
            ]
        }

# Command-line interface
async def main():
    parser = argparse.ArgumentParser(description="ProPentestKit AI Integration")
    parser.add_argument("--target", "-t", help="Target to analyze")
    parser.add_argument("--nmap-file", help="Nmap results file to analyze")
    parser.add_argument("--nikto-file", help="Nikto results file to analyze")
    parser.add_argument("--gobuster-file", help="Gobuster results file to analyze")
    parser.add_argument("--deep-scan", action="store_true", help="Perform deep scan with AI")
    parser.add_argument("--scan-type", default="auto", choices=["auto", "web", "github", "apk", "local"])
    parser.add_argument("--status", action="store_true", help="Show integration status")
    parser.add_argument("--config", help="Configuration file path")
    
    args = parser.parse_args()
    
    # Initialize integration
    integration = ProPentestAIIntegration(args.config or "config/ai_agent_config.json")
    
    if args.status:
        status = integration.get_agent_status()
        print("\n🤖 ProPentestKit AI Integration Status")
        print("="*50)
        print(f"Integration: {status['integration_status'].upper()}")
        print(f"AI Agent: {status['ai_agent']['name']}")
        print(f"Intelligence Level: {status['ai_agent']['intelligence_level']}/10")
        print(f"Output Directory: {status['output_directory']}")
        print("\nCapabilities:")
        for capability in status["capabilities"]:
            print(f"  ✅ {capability}")
        return
    
    # Validate target requirement for certain operations
    if (args.deep_scan or args.nmap_file or args.nikto_file or args.gobuster_file) and not args.target:
        print("❌ Error: --target is required for analysis operations")
        return
    
    # Perform requested operations
    results = []
    
    if args.nmap_file:
        print("\n🔍 Starting Nmap Analysis...")
        result = await integration.analyze_nmap_results(args.nmap_file, args.target)
        results.append(("Nmap Analysis", result))
    
    if args.nikto_file:
        print("\n🕷️ Starting Nikto Analysis...")
        result = await integration.analyze_nikto_results(args.nikto_file, args.target)
        results.append(("Nikto Analysis", result))
    
    if args.gobuster_file:
        print("\n📁 Starting Gobuster Analysis...")
        result = await integration.analyze_gobuster_results(args.gobuster_file, args.target)
        results.append(("Gobuster Analysis", result))
    
    if args.deep_scan:
        print("\n🚀 Starting Deep Scan with AI...")
        result = await integration.deep_scan_with_ai(args.target, args.scan_type)
        results.append(("Deep Scan", result))
    
    # Display results summary
    if results:
        print(f"\n📊 ANALYSIS SUMMARY")
        print("="*50)
        for analysis_type, result in results:
            success = result.get("success", False)
            status = "✅ SUCCESS" if success else "❌ FAILED"
            print(f"{analysis_type}: {status}")
            
            if success and "ai_analysis" in result:
                ai_analysis = result["ai_analysis"]
                if "executive_summary" in ai_analysis:
                    summary = ai_analysis["executive_summary"]
                    print(f"  🏆 Security Score: {summary.get('overall_security_score', 'N/A')}/100")
                    print(f"  🚨 Critical Issues: {summary.get('critical_issues_count', 0)}")
                    print(f"  ⚠️ Risk Level: {summary.get('risk_level', 'unknown').upper()}")
    else:
        print("\n❓ No analysis operations specified. Use --help for usage information.")

if __name__ == "__main__":
    asyncio.run(main())