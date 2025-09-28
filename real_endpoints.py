#!/usr/bin/env python3
"""
Real Endpoints Integration for ProPentest Station
Connects to actual scan tools and real AI analysis
"""

import os
import sys
import json
import asyncio
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

# Add paths for real integrations
sys.path.append(os.path.join(os.path.dirname(__file__), 'ai_agent'))
sys.path.append(os.path.join(os.path.dirname(__file__), 'scripts'))
sys.path.append(os.path.join(os.path.dirname(__file__), 'core'))

# Import tool discovery system
try:
    from tool_discovery import ToolDiscoveryEngine
    TOOL_DISCOVERY_AVAILABLE = True
except ImportError:
    TOOL_DISCOVERY_AVAILABLE = False

try:
    from pentest_agent import PentestAgent
    from run_full_scan import PentestOrchestrator
    REAL_TOOLS_AVAILABLE = True
except ImportError as e:
    print(f"[WARNING] Real tools not available: {e}")
    REAL_TOOLS_AVAILABLE = False

class RealScanEngine:
    """Actually run real scans using your existing tools"""

    def __init__(self):
        self.base_dir = Path(__file__).parent
        self.scans_dir = self.base_dir / "scans"
        self.reports_dir = self.base_dir / "reports"

        # Initialize tool discovery
        if TOOL_DISCOVERY_AVAILABLE:
            try:
                self.tool_discovery = ToolDiscoveryEngine(str(self.base_dir))
                print("[REAL] Tool discovery engine initialized")
            except Exception as e:
                self.tool_discovery = None
                print(f"[ERROR] Tool discovery failed: {e}")
        else:
            self.tool_discovery = None

        # Initialize AI agent
        if REAL_TOOLS_AVAILABLE:
            try:
                self.ai_agent = PentestAgent("RealScanEngine")
                print("[REAL] AI Agent initialized")
            except Exception as e:
                self.ai_agent = None
                print(f"[ERROR] AI Agent failed: {e}")
        else:
            self.ai_agent = None

    async def run_real_scan(self, target: str, intensity: str = "light") -> Dict:
        """Run actual scan using your real tools"""
        try:
            print(f"[REAL-SCAN] Starting {intensity} scan of {target}")

            # Start AI engagement
            if self.ai_agent:
                await self.ai_agent.start_engagement(target, "external")

            findings = []
            tools_used = []

            # Try to use real orchestrator
            if REAL_TOOLS_AVAILABLE:
                try:
                    orchestrator = PentestOrchestrator(target)
                    scan_result = await orchestrator.run_comprehensive_scan(
                        enable_backup=False,
                        scan_intensity=intensity
                    )

                    if scan_result and scan_result.get("vulnerabilities"):
                        findings.extend(scan_result["vulnerabilities"])
                        tools_used.extend(scan_result.get("tools_executed", []))
                        print(f"[REAL-SCAN] Orchestrator found {len(findings)} findings")

                except Exception as e:
                    print(f"[WARNING] Orchestrator failed: {e}")

            # Fallback to individual tools
            if not findings:
                findings = await self._run_individual_tools(target, intensity)

            # Get AI analysis of findings
            ai_analysis = {}
            if self.ai_agent and findings:
                try:
                    ai_analysis = await self._get_ai_analysis(target, findings)
                except Exception as e:
                    print(f"[WARNING] AI analysis failed: {e}")

            return {
                "target": target,
                "findings": findings,
                "findings_count": len(findings),
                "tools_used": tools_used,
                "ai_analysis": ai_analysis,
                "scan_time": datetime.now().isoformat(),
                "status": "completed"
            }

        except Exception as e:
            print(f"[ERROR] Real scan failed: {e}")
            return {
                "target": target,
                "findings": [],
                "error": str(e),
                "status": "failed"
            }

    async def _run_individual_tools(self, target: str, intensity: str) -> List[Dict]:
        """Run individual tools when orchestrator isn't available"""
        findings = []

        # Try nmap
        try:
            nmap_result = await self._run_nmap(target, intensity)
            findings.extend(nmap_result)
        except Exception as e:
            print(f"[WARNING] nmap failed: {e}")

        # Try nuclei if available
        try:
            nuclei_result = await self._run_nuclei(target)
            findings.extend(nuclei_result)
        except Exception as e:
            print(f"[WARNING] nuclei failed: {e}")

        # Check existing scan files
        try:
            file_findings = self._load_existing_scans(target)
            findings.extend(file_findings)
        except Exception as e:
            print(f"[WARNING] file loading failed: {e}")

        return findings

    async def _run_nmap(self, target: str, intensity: str) -> List[Dict]:
        """Run real nmap scan using discovered tool"""
        try:
            # Get nmap path from tool discovery
            nmap_path = self._get_tool_path("nmap")
            if not nmap_path:
                print("[ERROR] nmap not found in system")
                return []

            # Choose nmap options based on intensity
            if intensity == "light":
                cmd = [nmap_path, "-sC", "-sV", "-T4", target]
            elif intensity == "aggressive":
                cmd = [nmap_path, "-sC", "-sV", "-T4", "-p-", target]
            else:
                cmd = [nmap_path, "-sC", "-sV", "-T4", target]

            print(f"[NMAP] Running: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            findings = []
            if result.returncode == 0:
                # Parse nmap output
                lines = result.stdout.split('\n')
                for line in lines:
                    if "open" in line.lower() and "/" in line:
                        port_info = line.strip()
                        findings.append({
                            "tool": "nmap",
                            "type": "open_port",
                            "description": f"Open port detected: {port_info}",
                            "severity": "INFO",
                            "details": port_info
                        })
                    elif "vulners" in line.lower() or "exploit" in line.lower():
                        findings.append({
                            "tool": "nmap",
                            "type": "potential_vulnerability",
                            "description": line.strip(),
                            "severity": "MEDIUM"
                        })

            print(f"[NMAP] Found {len(findings)} findings")
            return findings

        except Exception as e:
            print(f"[ERROR] nmap execution failed: {e}")
            return []

    async def _run_nuclei(self, target: str) -> List[Dict]:
        """Run real nuclei scan using discovered tool"""
        try:
            # Get nuclei path from tool discovery
            nuclei_path = self._get_tool_path("nuclei")
            if not nuclei_path:
                print("[WARNING] nuclei not found in system")
                return []

            cmd = [nuclei_path, "-u", f"http://{target}", "-severity", "critical,high,medium", "-json"]
            print(f"[NUCLEI] Running: {' '.join(cmd)}")

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            findings = []
            if result.returncode == 0 and result.stdout:
                # Parse nuclei JSON output
                for line in result.stdout.strip().split('\n'):
                    if line.strip():
                        try:
                            vuln = json.loads(line)
                            findings.append({
                                "tool": "nuclei",
                                "type": vuln.get("template-id", "vulnerability"),
                                "description": vuln.get("info", {}).get("name", "Nuclei finding"),
                                "severity": vuln.get("info", {}).get("severity", "MEDIUM").upper(),
                                "details": vuln
                            })
                        except json.JSONDecodeError:
                            continue

            print(f"[NUCLEI] Found {len(findings)} findings")
            return findings

        except Exception as e:
            print(f"[ERROR] nuclei execution failed: {e}")
            return []

    def _load_existing_scans(self, target: str) -> List[Dict]:
        """Load findings from existing scan files"""
        findings = []

        # Check for existing JSON reports
        json_dir = self.reports_dir / "json"
        if json_dir.exists():
            for json_file in json_dir.glob(f"*{target}*.json"):
                try:
                    with open(json_file, 'r') as f:
                        data = json.load(f)

                    # Extract vulnerabilities
                    if isinstance(data, dict):
                        vulns = data.get("vulnerabilities", [])
                        for vuln in vulns[:5]:  # Limit to 5 per file
                            findings.append({
                                "tool": vuln.get("tool", "existing_scan"),
                                "type": vuln.get("type", "vulnerability"),
                                "description": vuln.get("description", "Previous scan finding"),
                                "severity": vuln.get("severity", "MEDIUM"),
                                "source_file": str(json_file)
                            })

                except Exception as e:
                    print(f"[WARNING] Failed to load {json_file}: {e}")

        # Check scan directories
        for tool_dir in ["nmap", "nuclei", "gobuster", "subfinder"]:
            tool_path = self.scans_dir / tool_dir
            if tool_path.exists():
                for scan_file in tool_path.glob(f"*{target}*"):
                    try:
                        if scan_file.stat().st_size > 0:
                            findings.append({
                                "tool": tool_dir,
                                "type": "file_output",
                                "description": f"Scan output available: {scan_file.name}",
                                "severity": "INFO",
                                "file_path": str(scan_file)
                            })
                    except Exception:
                        continue

        print(f"[FILES] Loaded {len(findings)} findings from existing scans")
        return findings

    async def _get_ai_analysis(self, target: str, findings: List[Dict]) -> Dict:
        """Get real AI analysis of findings"""
        try:
            if not self.ai_agent:
                return {}

            # Use AI reasoning engine
            if hasattr(self.ai_agent, 'reasoning_engine'):
                context = {
                    "target": target,
                    "findings": findings,
                    "findings_count": len(findings)
                }

                analysis = self.ai_agent.reasoning_engine.reason(
                    problem=f"Analyze security findings for {target}",
                    context=context,
                    reasoning_type="vulnerability_analysis"
                )

                return {
                    "risk_level": "HIGH" if len(findings) > 5 else "MEDIUM" if len(findings) > 0 else "LOW",
                    "analysis": str(analysis),
                    "recommendations": f"Found {len(findings)} security issues requiring review",
                    "confidence": 0.85
                }

        except Exception as e:
            print(f"[ERROR] AI analysis failed: {e}")

        return {}

    def get_real_scan_history(self) -> List[Dict]:
        """Get actual scan history from AI agent"""
        try:
            if self.ai_agent:
                return self.ai_agent.memory_system.get_scan_history()
        except Exception as e:
            print(f"[ERROR] Failed to get scan history: {e}")

        return []

    def get_file_categories(self) -> Dict[str, List[Dict]]:
        """Get real file organization by categories"""
        categories = {
            "scans": [],
            "reports": [],
            "osint": [],
            "exploits": []
        }

        try:
            # Scan files
            for tool in ["nmap", "nuclei", "gobuster", "subfinder", "ffuf"]:
                tool_dir = self.scans_dir / tool
                if tool_dir.exists():
                    for file_path in tool_dir.iterdir():
                        if file_path.is_file():
                            size = file_path.stat().st_size
                            categories["scans"].append({
                                "name": file_path.name,
                                "size": f"{size // 1024}KB" if size > 1024 else f"{size}B",
                                "path": str(file_path),
                                "tool": tool
                            })

            # Report files
            reports_dir = self.reports_dir
            for subdir in ["html", "json"]:
                report_path = reports_dir / subdir
                if report_path.exists():
                    for file_path in report_path.iterdir():
                        if file_path.is_file():
                            size = file_path.stat().st_size
                            categories["reports"].append({
                                "name": file_path.name,
                                "size": f"{size // 1024}KB" if size > 1024 else f"{size}B",
                                "path": str(file_path),
                                "type": subdir
                            })

            # OSINT files (SpiderFoot, etc.)
            osint_dir = self.scans_dir / "spiderfoot"
            if osint_dir.exists():
                for file_path in osint_dir.iterdir():
                    if file_path.is_file():
                        size = file_path.stat().st_size
                        categories["osint"].append({
                            "name": file_path.name,
                            "size": f"{size // 1024}KB" if size > 1024 else f"{size}B",
                            "path": str(file_path),
                            "tool": "spiderfoot"
                        })

            # Exploit files
            exploits_dir = self.scans_dir / "searchsploit"
            if exploits_dir.exists():
                for file_path in exploits_dir.iterdir():
                    if file_path.is_file():
                        size = file_path.stat().st_size
                        categories["exploits"].append({
                            "name": file_path.name,
                            "size": f"{size // 1024}KB" if size > 1024 else f"{size}B",
                            "path": str(file_path),
                            "tool": "searchsploit"
                        })

        except Exception as e:
            print(f"[ERROR] File categorization failed: {e}")

        return categories

    def _get_tool_path(self, tool_name: str) -> Optional[str]:
        """Get tool executable path from discovery engine"""
        if self.tool_discovery:
            try:
                # Try to get from cache first
                if tool_name in self.tool_discovery.tool_cache:
                    tool = self.tool_discovery.tool_cache[tool_name]
                    if tool.is_available and tool.executable_path:
                        return tool.executable_path
                
                # If not in cache or not available, try to discover
                discovered_tool = self.tool_discovery.discover_tool(tool_name, "unknown", "Real scan tool")
                if discovered_tool and discovered_tool.is_available:
                    return discovered_tool.executable_path
                    
            except Exception as e:
                print(f"[WARNING] Tool discovery failed for {tool_name}: {e}")
        
        # Fallback to system PATH
        import shutil
        return shutil.which(tool_name)

    def get_available_tools(self) -> Dict[str, Any]:
        """Get comprehensive list of available tools"""
        if self.tool_discovery:
            try:
                return {
                    "available_tools": [
                        {
                            "name": tool.name,
                            "category": tool.category,
                            "version": tool.version,
                            "path": tool.executable_path,
                            "examples": tool.usage_examples
                        }
                        for tool in self.tool_discovery.get_available_tools()
                    ],
                    "recommendations": {
                        "web": [t.name for t in self.tool_discovery.get_tool_recommendations("web")],
                        "network": [t.name for t in self.tool_discovery.get_tool_recommendations("network")],
                        "wireless": [t.name for t in self.tool_discovery.get_tool_recommendations("wireless")]
                    },
                    "tool_report": self.tool_discovery.generate_tool_report()
                }
            except Exception as e:
                print(f"[ERROR] Failed to get available tools: {e}")
        
        return {"error": "Tool discovery not available"}

# Global instance
real_scan_engine = RealScanEngine()
