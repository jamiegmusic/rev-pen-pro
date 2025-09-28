#!/usr/bin/env python3
"""
Comprehensive Tool Discovery System for ProPentestKit
Discovers, catalogs, and manages all available penetration testing tools
"""

import os
import sys
import json
import shutil
import subprocess
import platform
from pathlib import Path
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass, asdict
from datetime import datetime
import logging

@dataclass
class PentestTool:
    """Representation of a penetration testing tool"""
    name: str
    category: str
    description: str
    executable_path: Optional[str] = None
    version: Optional[str] = None
    is_available: bool = False
    install_method: Optional[str] = None
    dependencies: List[str] = None
    platforms: List[str] = None
    usage_examples: List[str] = None
    confidence_level: float = 0.0

    def __post_init__(self):
        if self.dependencies is None:
            self.dependencies = []
        if self.platforms is None:
            self.platforms = ["Windows", "Linux", "macOS"]
        if self.usage_examples is None:
            self.usage_examples = []

class ToolDiscoveryEngine:
    """Advanced tool discovery and management system"""

    def __init__(self, base_dir: Optional[str] = None):
        self.base_dir = Path(base_dir or os.path.dirname(os.path.dirname(__file__)))
        self.cache_file = self.base_dir / "core" / "tool_cache.json"
        self.logger = logging.getLogger("ToolDiscovery")
        
        # Tool categories with comprehensive tool lists
        self.tool_categories = {
            "reconnaissance": {
                "description": "Information gathering and reconnaissance tools",
                "tools": [
                    "nmap", "masscan", "naabu", "rustscan", "zmap",
                    "amass", "subfinder", "assetfinder", "findomain", "github-subdomains",
                    "dnsrecon", "fierce", "dnsgen", "altdns", "dnsvalidator",
                    "whois", "dig", "nslookup", "host", "theHarvester",
                    "recon-ng", "maltego", "spiderfoot", "shodan",
                    "censys", "waybackurls", "gau", "hakrawler"
                ]
            },
            "enumeration": {
                "description": "Service and application enumeration",
                "tools": [
                    "gobuster", "dirbuster", "dirb", "feroxbuster", "ffuf",
                    "wfuzz", "dirsearch", "nikto", "davtest", "wig",
                    "whatweb", "wappalyzer", "builtwith", "retire.js",
                    "enum4linux", "smbclient", "smbmap", "rpcclient",
                    "ldapsearch", "snmpwalk", "onesixtyone", "nbtscan"
                ]
            },
            "vulnerability_scanning": {
                "description": "Vulnerability detection and scanning",
                "tools": [
                    "nuclei", "openvas", "nessus", "nexpose", "qualys",
                    "nikto", "skipfish", "w3af", "arachni", "zap",
                    "burpsuite", "sqlmap", "nosqlmap", "commix",
                    "xsshunter", "dalfox", "xsstrike", "paramspider"
                ]
            },
            "exploitation": {
                "description": "Exploitation frameworks and tools",
                "tools": [
                    "metasploit", "empire", "cobalt-strike", "armitage",
                    "beef", "social-engineer-toolkit", "veil", "thefatrat",
                    "msfvenom", "shellter", "evasion", "covenant",
                    "powersploit", "nishang", "invoke-obfuscation",
                    "unicorn", "fatrat", "phantom-evasion"
                ]
            },
            "post_exploitation": {
                "description": "Post-exploitation and persistence tools",
                "tools": [
                    "bloodhound", "sharphound", "powerup", "winpeas",
                    "linpeas", "privilege-escalation-awesome-scripts-suite",
                    "gtfobins", "lolbas", "mimikatz", "lazagne",
                    "secretsdump", "hashcat", "john", "hydra",
                    "medusa", "ncrack", "patator", "crowbar"
                ]
            },
            "wireless": {
                "description": "Wireless security testing tools",
                "tools": [
                    "aircrack-ng", "wifite", "wifiphisher", "eaphammer",
                    "hostapd-wpe", "bettercap", "kismet", "reaver",
                    "pixiewps", "wpspin", "wash", "airodump-ng",
                    "aireplay-ng", "airmon-ng", "mdk3", "mdk4"
                ]
            },
            "forensics": {
                "description": "Digital forensics and analysis",
                "tools": [
                    "volatility", "rekall", "autopsy", "sleuthkit",
                    "foremost", "binwalk", "strings", "hexdump",
                    "xxd", "file", "exiftool", "steghide",
                    "stegsolve", "zsteg", "outguess", "stepic"
                ]
            },
            "social_engineering": {
                "description": "Social engineering and phishing tools",
                "tools": [
                    "set", "gophish", "king-phisher", "social-engineer-toolkit",
                    "phishing-frenzy", "lucy", "beef", "maltego",
                    "creepy", "sherlock", "osintgram", "instaloader",
                    "twint", "phoneinfoga", "holehe", "whatsmyname"
                ]
            },
            "reverse_engineering": {
                "description": "Reverse engineering and binary analysis",
                "tools": [
                    "ghidra", "ida", "radare2", "x64dbg", "ollydbg",
                    "windbg", "gdb", "objdump", "readelf", "nm",
                    "strace", "ltrace", "wireshark", "tshark",
                    "tcpdump", "netcat", "socat", "ncat"
                ]
            },
            "reporting": {
                "description": "Reporting and documentation tools",
                "tools": [
                    "cherrytree", "keepnote", "dradis", "serpico",
                    "pwndoc", "sysreptor", "defectdojo", "faraday",
                    "ghostwriter", "ptportal", "reconng", "magictree"
                ]
            }
        }

        # Initialize cache
        self.tool_cache: Dict[str, PentestTool] = {}
        self.load_cache()

    def discover_all_tools(self) -> Dict[str, List[PentestTool]]:
        """Comprehensive tool discovery across all categories"""
        print("[DISCOVERY] Starting comprehensive tool discovery...")
        
        discovered_tools = {}
        total_found = 0
        
        for category, info in self.tool_categories.items():
            print(f"[DISCOVERY] Scanning {category.replace('_', ' ').title()} tools...")
            
            category_tools = []
            for tool_name in info["tools"]:
                tool = self.discover_tool(tool_name, category, info["description"])
                if tool:
                    category_tools.append(tool)
                    self.tool_cache[tool_name] = tool
                    if tool.is_available:
                        total_found += 1

            discovered_tools[category] = category_tools
            print(f"[DISCOVERY] {category}: {len([t for t in category_tools if t.is_available])} available tools")

        self.save_cache()
        print(f"[DISCOVERY] Complete! {total_found} tools available")
        return discovered_tools

    def discover_tool(self, tool_name: str, category: str, category_desc: str) -> Optional[PentestTool]:
        """Discover and analyze a specific tool"""
        tool = PentestTool(
            name=tool_name,
            category=category,
            description=f"{category_desc} - {tool_name}"
        )

        # Check if tool is in cache and still valid
        if tool_name in self.tool_cache:
            cached_tool = self.tool_cache[tool_name]
            if cached_tool.executable_path and os.path.exists(cached_tool.executable_path):
                return cached_tool

        # Discover tool location and availability
        tool.executable_path = self.find_executable(tool_name)
        tool.is_available = tool.executable_path is not None

        if tool.is_available:
            # Try to get version
            tool.version = self.get_tool_version(tool_name, tool.executable_path)
            
            # Add tool-specific configuration
            tool = self.enhance_tool_info(tool)
            
            tool.confidence_level = 0.9  # High confidence for discovered tools

        return tool

    def find_executable(self, tool_name: str) -> Optional[str]:
        """Find executable path for a tool"""
        # Check common variations of tool names
        variations = [
            tool_name,
            tool_name.replace('-', ''),
            tool_name.replace('_', ''),
            f"{tool_name}.exe",
            f"{tool_name}.py",
            f"{tool_name}.sh"
        ]

        for variation in variations:
            # Use shutil.which to find in PATH
            executable = shutil.which(variation)
            if executable:
                return executable

        # Check common installation directories
        common_paths = self.get_common_tool_paths()
        
        for base_path in common_paths:
            if not os.path.exists(base_path):
                continue
                
            for variation in variations:
                full_path = os.path.join(base_path, variation)
                if os.path.exists(full_path) and os.access(full_path, os.X_OK):
                    return full_path

        # Check in current project directories
        project_paths = [
            self.base_dir / "tools",
            self.base_dir / "scripts",
            self.base_dir / "exploits",
            self.base_dir / "bin"
        ]

        for proj_path in project_paths:
            if not proj_path.exists():
                continue
                
            for variation in variations:
                full_path = proj_path / variation
                if full_path.exists():
                    return str(full_path)

        return None

    def get_common_tool_paths(self) -> List[str]:
        """Get common paths where pentest tools are installed"""
        system = platform.system().lower()
        
        if system == "windows":
            return [
                r"C:\Tools",
                r"C:\PentestTools", 
                r"C:\Program Files",
                r"C:\Program Files (x86)",
                r"C:\Windows\System32",
                os.path.expanduser("~\\AppData\\Local\\Programs"),
                os.path.expanduser("~\\Desktop"),
                os.path.expanduser("~\\Tools")
            ]
        else:
            return [
                "/usr/bin",
                "/usr/local/bin",
                "/opt",
                "/usr/share",
                "/home/kali/Tools",
                os.path.expanduser("~/tools"),
                os.path.expanduser("~/bin"),
                "/usr/local/share"
            ]

    def get_tool_version(self, tool_name: str, executable_path: str) -> Optional[str]:
        """Attempt to get tool version"""
        version_flags = ["--version", "-v", "-V", "version", "help"]
        
        for flag in version_flags:
            try:
                result = subprocess.run([executable_path, flag], 
                                     capture_output=True, text=True, 
                                     timeout=5)
                if result.returncode == 0 and result.stdout:
                    # Extract version from output
                    lines = result.stdout.split('\n')[:3]  # First 3 lines
                    for line in lines:
                        if any(v in line.lower() for v in ['version', 'v.', 'ver']):
                            return line.strip()
                    return lines[0].strip() if lines else None
            except Exception:
                continue
        
        return None

    def enhance_tool_info(self, tool: PentestTool) -> PentestTool:
        """Add enhanced information for specific tools"""
        enhancements = {
            "nmap": {
                "description": "Network discovery and security auditing utility",
                "install_method": "apt install nmap | choco install nmap",
                "usage_examples": [
                    "nmap -sC -sV target",
                    "nmap -p- target",
                    "nmap --script vuln target"
                ]
            },
            "nuclei": {
                "description": "Fast and customizable vulnerability scanner",
                "install_method": "go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest",
                "usage_examples": [
                    "nuclei -u https://target.com",
                    "nuclei -l targets.txt -t cves/",
                    "nuclei -u target -severity critical,high"
                ]
            },
            "gobuster": {
                "description": "Directory/file, DNS and VHost busting tool",
                "install_method": "go install github.com/OJ/gobuster/v3@latest",
                "usage_examples": [
                    "gobuster dir -u http://target.com -w /path/to/wordlist",
                    "gobuster dns -d target.com -w /path/to/subdomains.txt"
                ]
            },
            "sqlmap": {
                "description": "Automatic SQL injection and database takeover tool",
                "install_method": "git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git",
                "usage_examples": [
                    "sqlmap -u 'http://target.com/page.php?id=1'",
                    "sqlmap -r request.txt --dbs"
                ]
            },
            "metasploit": {
                "description": "Penetration testing framework",
                "install_method": "curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall && chmod 755 msfinstall && ./msfinstall",
                "usage_examples": [
                    "msfconsole",
                    "msfvenom -p windows/meterpreter/reverse_tcp LHOST=IP LPORT=4444 -f exe > payload.exe"
                ]
            }
        }

        if tool.name in enhancements:
            enhancement = enhancements[tool.name]
            tool.description = enhancement.get("description", tool.description)
            tool.install_method = enhancement.get("install_method")
            tool.usage_examples = enhancement.get("usage_examples", [])

        return tool

    def search_tools(self, query: str, category_filter: Optional[str] = None) -> List[PentestTool]:
        """Search tools by name, description, or category"""
        query_lower = query.lower()
        results = []

        for tool in self.tool_cache.values():
            # Category filter
            if category_filter and tool.category != category_filter:
                continue

            # Search in name and description
            if (query_lower in tool.name.lower() or 
                query_lower in tool.description.lower() or
                any(query_lower in example.lower() for example in tool.usage_examples)):
                results.append(tool)

        # Sort by availability and name
        results.sort(key=lambda x: (not x.is_available, x.name))
        return results

    def get_available_tools(self, category: Optional[str] = None) -> List[PentestTool]:
        """Get all available tools, optionally filtered by category"""
        available = [tool for tool in self.tool_cache.values() 
                    if tool.is_available]
        
        if category:
            available = [tool for tool in available if tool.category == category]

        return sorted(available, key=lambda x: x.name)

    def get_tool_recommendations(self, target_type: str = "web") -> List[PentestTool]:
        """Get recommended tools for specific target types"""
        recommendations = {
            "web": ["nmap", "gobuster", "nuclei", "sqlmap", "nikto", "burpsuite"],
            "network": ["nmap", "masscan", "naabu", "nuclei", "metasploit"],
            "wireless": ["aircrack-ng", "wifite", "bettercap", "reaver"],
            "ad": ["bloodhound", "impacket", "powerview", "enum4linux"],
            "mobile": ["mobsf", "frida", "objection", "drozer"]
        }

        tool_names = recommendations.get(target_type, [])
        return [self.tool_cache[name] for name in tool_names 
                if name in self.tool_cache and self.tool_cache[name].is_available]

    def generate_tool_report(self) -> Dict[str, Any]:
        """Generate comprehensive tool availability report"""
        report = {
            "timestamp": datetime.now().isoformat(),
            "system": {
                "platform": platform.system(),
                "architecture": platform.architecture()[0]
            },
            "summary": {
                "total_tools_cataloged": len(self.tool_cache),
                "available_tools": len([t for t in self.tool_cache.values() if t.is_available]),
                "missing_tools": len([t for t in self.tool_cache.values() if not t.is_available])
            },
            "categories": {},
            "top_available_tools": [],
            "missing_critical_tools": []
        }

        # Categorize tools
        for category in self.tool_categories.keys():
            category_tools = [t for t in self.tool_cache.values() if t.category == category]
            available_count = len([t for t in category_tools if t.is_available])
            
            report["categories"][category] = {
                "total": len(category_tools),
                "available": available_count,
                "percentage": (available_count / len(category_tools) * 100) if category_tools else 0
            }

        # Top available tools (sorted by confidence)
        available_tools = [t for t in self.tool_cache.values() if t.is_available]
        report["top_available_tools"] = [
            {
                "name": tool.name,
                "category": tool.category,
                "version": tool.version,
                "path": tool.executable_path
            }
            for tool in sorted(available_tools, key=lambda x: x.confidence_level, reverse=True)[:20]
        ]

        # Critical missing tools
        critical_tools = ["nmap", "nuclei", "gobuster", "sqlmap", "metasploit", "burpsuite"]
        missing_critical = [name for name in critical_tools 
                           if name in self.tool_cache and not self.tool_cache[name].is_available]
        
        report["missing_critical_tools"] = missing_critical

        return report

    def install_tool_suggestions(self, tool_name: str) -> Dict[str, str]:
        """Provide installation suggestions for a tool"""
        if tool_name not in self.tool_cache:
            return {"error": f"Tool '{tool_name}' not found in catalog"}

        tool = self.tool_cache[tool_name]
        
        if tool.is_available:
            return {"status": "already_installed", "path": tool.executable_path}

        suggestions = {
            "tool": tool_name,
            "category": tool.category,
            "description": tool.description
        }

        if tool.install_method:
            suggestions["install_method"] = tool.install_method
        else:
            # Generate generic suggestions
            system = platform.system().lower()
            if system == "windows":
                suggestions["install_suggestions"] = [
                    f"choco install {tool_name}",
                    f"Download from official website",
                    f"Install via package manager"
                ]
            else:
                suggestions["install_suggestions"] = [
                    f"apt install {tool_name}",
                    f"yum install {tool_name}",
                    f"git clone and compile from source"
                ]

        return suggestions

    def save_cache(self):
        """Save tool cache to file"""
        try:
            cache_data = {
                "timestamp": datetime.now().isoformat(),
                "tools": {name: asdict(tool) for name, tool in self.tool_cache.items()}
            }
            
            os.makedirs(os.path.dirname(self.cache_file), exist_ok=True)
            with open(self.cache_file, 'w') as f:
                json.dump(cache_data, f, indent=2)
                
        except Exception as e:
            self.logger.error(f"Failed to save tool cache: {e}")

    def load_cache(self):
        """Load tool cache from file"""
        try:
            if self.cache_file.exists():
                with open(self.cache_file, 'r') as f:
                    cache_data = json.load(f)
                
                for name, tool_data in cache_data.get("tools", {}).items():
                    self.tool_cache[name] = PentestTool(**tool_data)
                    
        except Exception as e:
            self.logger.error(f"Failed to load tool cache: {e}")
            self.tool_cache = {}

if __name__ == "__main__":
    """Test tool discovery system"""
    
    # Initialize discovery engine
    discovery = ToolDiscoveryEngine()
    
    if len(sys.argv) > 1:
        command = sys.argv[1]
        
        if command == "discover":
            # Full discovery
            tools = discovery.discover_all_tools()
            report = discovery.generate_tool_report()
            print(json.dumps(report, indent=2))
            
        elif command == "search" and len(sys.argv) > 2:
            # Search for tools
            query = sys.argv[2]
            results = discovery.search_tools(query)
            
            print(f"\nSearch results for '{query}':")
            for tool in results[:10]:  # Top 10 results
                status = "✓ Available" if tool.is_available else "✗ Missing"
                print(f"  {tool.name} ({tool.category}) - {status}")
                if tool.executable_path:
                    print(f"    Path: {tool.executable_path}")
                    
        elif command == "recommend" and len(sys.argv) > 2:
            # Tool recommendations
            target_type = sys.argv[2]
            recommendations = discovery.get_tool_recommendations(target_type)
            
            print(f"\nRecommended tools for {target_type}:")
            for tool in recommendations:
                print(f"  ✓ {tool.name} - {tool.description}")
                
        elif command == "install" and len(sys.argv) > 2:
            # Installation suggestions
            tool_name = sys.argv[2]
            suggestions = discovery.install_tool_suggestions(tool_name)
            print(json.dumps(suggestions, indent=2))
            
    else:
        print("Usage:")
        print("  python tool_discovery.py discover")
        print("  python tool_discovery.py search <query>")
        print("  python tool_discovery.py recommend <web|network|wireless|ad|mobile>")
        print("  python tool_discovery.py install <tool_name>")