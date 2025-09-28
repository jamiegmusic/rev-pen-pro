#!/usr/bin/env python3
"""
AI Reverse Engineering Suite for ProPentestKit
Advanced decompilation station with AI-powered analysis
"""

import os
import sys
import json
import time
import hashlib
import subprocess
import sqlite3
from pathlib import Path
import tempfile
import zipfile
import struct

class AIReverseEngineering:
    def __init__(self):
        self.version = "2.0.0"
        self.kit_root = Path(__file__).parent
        self.db_path = self.kit_root / "ai_reversing.db"
        self.tools_cache = {}
        self.init_database()

    def init_database(self):
        """Initialize reverse engineering database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Create tables for analysis results
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS analysis_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_file TEXT NOT NULL,
                    session_id TEXT UNIQUE NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    analysis_type TEXT,
                    status TEXT,
                    results TEXT
                )
            ''')

            cursor.execute('''
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT,
                    vulnerability_type TEXT,
                    severity TEXT,
                    description TEXT,
                    location TEXT,
                    exploit_potential TEXT,
                    mitigation TEXT,
                    FOREIGN KEY (session_id) REFERENCES analysis_sessions (session_id)
                )
            ''')

            cursor.execute('''
                CREATE TABLE IF NOT EXISTS reverse_artifacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT,
                    artifact_type TEXT,
                    name TEXT,
                    content TEXT,
                    metadata TEXT,
                    FOREIGN KEY (session_id) REFERENCES analysis_sessions (session_id)
                )
            ''')

            conn.commit()
            conn.close()

        except Exception as e:
            print(f"Database initialization error: {e}")

    def create_decompilation_station(self, target_file):
        """Create comprehensive decompilation analysis station"""
        session_id = hashlib.md5(f"{target_file}_{time.time()}".encode()).hexdigest()

        station = {
            "session_id": session_id,
            "target": target_file,
            "timestamp": time.time(),
            "tools": self.prepare_analysis_tools(),
            "results": {}
        }

        # Determine file type and prepare appropriate tools
        file_type = self.identify_file_type(target_file)
        station["file_type"] = file_type

        if file_type == "android_apk":
            station["android_tools"] = self.prepare_android_tools()
        elif file_type == "windows_exe":
            station["windows_tools"] = self.prepare_windows_tools()
        elif file_type == "ios_ipa":
            station["ios_tools"] = self.prepare_ios_tools()
        elif file_type == "web_app":
            station["web_tools"] = self.prepare_web_tools()

        return station

    def identify_file_type(self, file_path):
        """Identify file type for appropriate analysis"""
        file_path = Path(file_path)

        if not file_path.exists():
            return "unknown"

        # Check by extension first
        ext = file_path.suffix.lower()
        if ext == ".apk":
            return "android_apk"
        elif ext in [".exe", ".dll", ".sys"]:
            return "windows_exe"
        elif ext == ".ipa":
            return "ios_ipa"
        elif ext in [".js", ".html", ".php"]:
            return "web_app"

        # Check by file signature
        try:
            with open(file_path, 'rb') as f:
                header = f.read(16)

            # APK (ZIP signature)
            if header[:4] == b'PK\x03\x04':
                return "android_apk"
            # PE executable
            elif header[:2] == b'MZ':
                return "windows_exe"
            # ELF binary
            elif header[:4] == b'\x7fELF':
                return "linux_elf"

        except Exception:
            pass

        return "unknown"

    def prepare_analysis_tools(self):
        """Prepare general analysis tools"""
        return {
            "hex_analysis": self.hex_analyzer,
            "string_extraction": self.string_extractor,
            "entropy_analysis": self.entropy_analyzer,
            "signature_scanner": self.signature_scanner,
            "memory_analyzer": self.memory_analyzer
        }

    def prepare_android_tools(self):
        """Prepare Android-specific reverse engineering tools"""
        return {
            "apktool_decompile": self.apktool_decompile,
            "jadx_decompile": self.jadx_decompile,
            "dex_analysis": self.dex_analyzer,
            "manifest_analysis": self.manifest_analyzer,
            "certificate_analysis": self.certificate_analyzer,
            "resource_extraction": self.resource_extractor,
            "native_lib_analysis": self.native_lib_analyzer,
            "smali_patcher": self.smali_patcher,
            "obfuscation_detector": self.obfuscation_detector
        }

    def prepare_windows_tools(self):
        """Prepare Windows-specific reverse engineering tools"""
        return {
            "pe_analyzer": self.pe_analyzer,
            "disassembler": self.disassembler,
            "api_scanner": self.api_scanner,
            "packer_detector": self.packer_detector,
            "debugger_detector": self.debugger_detector,
            "import_analyzer": self.import_analyzer,
            "section_analyzer": self.section_analyzer,
            "string_decoder": self.string_decoder
        }

    def prepare_ios_tools(self):
        """Prepare iOS-specific reverse engineering tools"""
        return {
            "ipa_extractor": self.ipa_extractor,
            "mach_o_analyzer": self.macho_analyzer,
            "class_dump": self.class_dump,
            "otool_analysis": self.otool_analysis,
            "hopper_analysis": self.hopper_analysis,
            "keychain_analyzer": self.keychain_analyzer
        }

    def prepare_web_tools(self):
        """Prepare web application reverse engineering tools"""
        return {
            "js_deobfuscator": self.js_deobfuscator,
            "source_mapper": self.source_mapper,
            "api_endpoint_extractor": self.api_endpoint_extractor,
            "dom_analyzer": self.dom_analyzer,
            "crypto_analyzer": self.crypto_analyzer
        }

    # Android Analysis Tools
    def apktool_decompile(self, apk_path, output_dir):
        """Decompile APK using APKTool"""
        try:
            cmd = f"apktool d {apk_path} -o {output_dir}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

            return {
                "status": "success" if result.returncode == 0 else "error",
                "output": result.stdout,
                "error": result.stderr,
                "output_directory": output_dir
            }
        except Exception as e:
            return {"status": "error", "error": str(e)}

    def jadx_decompile(self, apk_path, output_dir):
        """Decompile APK to Java using JADX"""
        try:
            cmd = f"jadx -d {output_dir} {apk_path}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

            return {
                "status": "success" if result.returncode == 0 else "error",
                "output": result.stdout,
                "error": result.stderr,
                "java_sources": output_dir
            }
        except Exception as e:
            return {"status": "error", "error": str(e)}

    def dex_analyzer(self, dex_path):
        """Analyze DEX file structure"""
        try:
            with open(dex_path, 'rb') as f:
                dex_header = f.read(112)  # DEX header is 112 bytes

            # Parse DEX header
            magic = dex_header[:8]
            checksum = struct.unpack('<I', dex_header[8:12])[0]
            file_size = struct.unpack('<I', dex_header[32:36])[0]
            class_defs_size = struct.unpack('<I', dex_header[96:100])[0]

            return {
                "magic": magic.hex(),
                "checksum": hex(checksum),
                "file_size": file_size,
                "class_count": class_defs_size,
                "analysis": "DEX file structure parsed successfully"
            }

        except Exception as e:
            return {"error": str(e)}

    def manifest_analyzer(self, manifest_path):
        """Analyze AndroidManifest.xml"""
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(manifest_path)
            root = tree.getroot()

            analysis = {
                "package": root.get('package'),
                "permissions": [],
                "activities": [],
                "services": [],
                "receivers": [],
                "security_issues": []
            }

            # Extract permissions
            for permission in root.findall('.//uses-permission'):
                perm_name = permission.get('{http://schemas.android.com/apk/res/android}name')
                analysis["permissions"].append(perm_name)

                # Check for dangerous permissions
                dangerous_perms = ['CAMERA', 'RECORD_AUDIO', 'ACCESS_FINE_LOCATION', 'READ_CONTACTS']
                if any(dangerous in perm_name for dangerous in dangerous_perms):
                    analysis["security_issues"].append(f"Dangerous permission: {perm_name}")

            # Extract components
            for activity in root.findall('.//activity'):
                analysis["activities"].append(activity.get('{http://schemas.android.com/apk/res/android}name'))

            return analysis

        except Exception as e:
            return {"error": str(e)}

    # Windows Analysis Tools
    def pe_analyzer(self, pe_path):
        """Analyze PE file structure"""
        try:
            with open(pe_path, 'rb') as f:
                # Read DOS header
                dos_header = f.read(64)
                if dos_header[:2] != b'MZ':
                    return {"error": "Not a valid PE file"}

                # Get PE header offset
                pe_offset = struct.unpack('<I', dos_header[60:64])[0]
                f.seek(pe_offset)

                # Read PE header
                pe_signature = f.read(4)
                if pe_signature != b'PE\x00\x00':
                    return {"error": "Invalid PE signature"}

                # Read COFF header
                coff_header = f.read(20)
                machine = struct.unpack('<H', coff_header[0:2])[0]
                num_sections = struct.unpack('<H', coff_header[2:4])[0]
                timestamp = struct.unpack('<I', coff_header[4:8])[0]

                return {
                    "machine": hex(machine),
                    "sections": num_sections,
                    "timestamp": timestamp,
                    "analysis": "PE structure analyzed"
                }

        except Exception as e:
            return {"error": str(e)}

    def api_scanner(self, pe_path):
        """Scan for Windows API calls"""
        try:
            with open(pe_path, 'rb') as f:
                content = f.read()

            # Common suspicious APIs
            suspicious_apis = [
                b'CreateProcess', b'WriteProcessMemory', b'VirtualAlloc',
                b'SetWindowsHook', b'RegSetValue', b'WinExec',
                b'ShellExecute', b'URLDownloadToFile'
            ]

            found_apis = []
            for api in suspicious_apis:
                if api in content:
                    found_apis.append(api.decode('utf-8'))

            return {
                "suspicious_apis": found_apis,
                "risk_level": "HIGH" if len(found_apis) > 5 else "MEDIUM" if found_apis else "LOW"
            }

        except Exception as e:
            return {"error": str(e)}

    # General Analysis Tools
    def hex_analyzer(self, file_path, offset=0, length=512):
        """Analyze file in hexadecimal"""
        try:
            with open(file_path, 'rb') as f:
                f.seek(offset)
                data = f.read(length)

            hex_output = []
            for i in range(0, len(data), 16):
                chunk = data[i:i+16]
                hex_bytes = ' '.join(f'{b:02x}' for b in chunk)
                ascii_chars = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
                hex_output.append(f"{offset+i:08x}: {hex_bytes:<48} {ascii_chars}")

            return {
                "offset": offset,
                "length": len(data),
                "hex_dump": hex_output
            }

        except Exception as e:
            return {"error": str(e)}

    def string_extractor(self, file_path, min_length=4):
        """Extract readable strings from file"""
        try:
            with open(file_path, 'rb') as f:
                content = f.read()

            strings = []
            current_string = ""

            for byte in content:
                if 32 <= byte <= 126:  # Printable ASCII
                    current_string += chr(byte)
                else:
                    if len(current_string) >= min_length:
                        strings.append(current_string)
                    current_string = ""

            # Add final string if valid
            if len(current_string) >= min_length:
                strings.append(current_string)

            # Filter for interesting strings
            interesting = []
            keywords = ['password', 'key', 'secret', 'token', 'api', 'http', 'ftp', 'sql']

            for string in strings:
                if any(keyword in string.lower() for keyword in keywords):
                    interesting.append(string)

            return {
                "total_strings": len(strings),
                "interesting_strings": interesting[:50],  # Limit output
                "all_strings": strings[:100] if len(strings) <= 100 else strings[:100]
            }

        except Exception as e:
            return {"error": str(e)}

    def entropy_analyzer(self, file_path):
        """Calculate file entropy to detect encryption/packing"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()

            if not data:
                return {"error": "Empty file"}

            # Calculate byte frequency
            byte_counts = [0] * 256
            for byte in data:
                byte_counts[byte] += 1

            # Calculate entropy
            entropy = 0
            data_len = len(data)

            for count in byte_counts:
                if count > 0:
                    probability = count / data_len
                    entropy -= probability * (probability.bit_length() - 1)

            # Interpretation
            if entropy > 7.5:
                interpretation = "HIGH - Likely encrypted or packed"
            elif entropy > 6.5:
                interpretation = "MEDIUM - Possibly compressed or obfuscated"
            else:
                interpretation = "LOW - Likely plain text or uncompressed"

            return {
                "entropy": entropy,
                "interpretation": interpretation,
                "file_size": data_len
            }

        except Exception as e:
            return {"error": str(e)}

    def comprehensive_analysis(self, target_file):
        """Run comprehensive reverse engineering analysis"""
        print(f"🔍 Starting comprehensive analysis of: {target_file}")

        # Create decompilation station
        station = self.create_decompilation_station(target_file)
        session_id = station["session_id"]

        results = {
            "session_id": session_id,
            "target_file": target_file,
            "file_type": station["file_type"],
            "timestamp": time.time(),
            "analysis_results": {}
        }

        # Run general analysis
        print("📊 Running general analysis...")
        results["analysis_results"]["hex_analysis"] = self.hex_analyzer(target_file)
        results["analysis_results"]["strings"] = self.string_extractor(target_file)
        results["analysis_results"]["entropy"] = self.entropy_analyzer(target_file)

        # Run file-type specific analysis
        file_type = station["file_type"]

        if file_type == "android_apk":
            print("🤖 Running Android-specific analysis...")
            results["analysis_results"]["android"] = self.analyze_android_apk(target_file)

        elif file_type == "windows_exe":
            print("🪟 Running Windows-specific analysis...")
            results["analysis_results"]["windows"] = self.analyze_windows_exe(target_file)

        # Save results to database
        self.save_analysis_results(session_id, results)

        print(f"✅ Analysis complete! Session ID: {session_id}")
        return results

    def analyze_android_apk(self, apk_path):
        """Comprehensive Android APK analysis"""
        results = {}

        # Create temporary directory for decompilation
        with tempfile.TemporaryDirectory() as temp_dir:
            apktool_dir = Path(temp_dir) / "apktool"
            jadx_dir = Path(temp_dir) / "jadx"

            # APKTool decompilation
            results["apktool"] = self.apktool_decompile(apk_path, str(apktool_dir))

            # JADX decompilation
            results["jadx"] = self.jadx_decompile(apk_path, str(jadx_dir))

            # Analyze manifest if available
            manifest_path = apktool_dir / "AndroidManifest.xml"
            if manifest_path.exists():
                results["manifest"] = self.manifest_analyzer(str(manifest_path))

        return results

    def analyze_windows_exe(self, exe_path):
        """Comprehensive Windows executable analysis"""
        results = {}

        # PE analysis
        results["pe_structure"] = self.pe_analyzer(exe_path)

        # API scanning
        results["api_analysis"] = self.api_scanner(exe_path)

        return results

    def save_analysis_results(self, session_id, results):
        """Save analysis results to database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO analysis_sessions
                (target_file, session_id, analysis_type, status, results)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                results["target_file"],
                session_id,
                results["file_type"],
                "completed",
                json.dumps(results)
            ))

            conn.commit()
            conn.close()

        except Exception as e:
            print(f"Error saving results: {e}")

    def generate_analysis_report(self, session_id):
        """Generate comprehensive analysis report"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM analysis_sessions WHERE session_id = ?
            ''', (session_id,))

            session = cursor.fetchone()
            if not session:
                return "Session not found"

            results = json.loads(session[5])  # results column

            report = f"""
# Reverse Engineering Analysis Report
**Session ID:** {session_id}
**Target:** {results['target_file']}
**File Type:** {results['file_type']}
**Analysis Date:** {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(results['timestamp']))}

## Executive Summary
File analyzed using AI-powered reverse engineering suite.

## File Information
- **Entropy:** {results['analysis_results'].get('entropy', {}).get('entropy', 'N/A')}
- **Interpretation:** {results['analysis_results'].get('entropy', {}).get('interpretation', 'N/A')}
- **Strings Found:** {results['analysis_results'].get('strings', {}).get('total_strings', 'N/A')}

## Security Assessment
"""

            # Add specific analysis based on file type
            if results['file_type'] == 'android_apk':
                android_results = results['analysis_results'].get('android', {})
                manifest = android_results.get('manifest', {})

                if manifest and 'security_issues' in manifest:
                    report += "\n### Android Security Issues:\n"
                    for issue in manifest['security_issues']:
                        report += f"- {issue}\n"

            elif results['file_type'] == 'windows_exe':
                windows_results = results['analysis_results'].get('windows', {})
                api_analysis = windows_results.get('api_analysis', {})

                if api_analysis and 'suspicious_apis' in api_analysis:
                    report += f"\n### Suspicious API Calls (Risk: {api_analysis.get('risk_level', 'Unknown')}):\n"
                    for api in api_analysis['suspicious_apis']:
                        report += f"- {api}\n"

            # Add interesting strings
            strings = results['analysis_results'].get('strings', {})
            if strings and 'interesting_strings' in strings:
                report += "\n### Interesting Strings:\n"
                for string in strings['interesting_strings'][:10]:  # Limit to 10
                    report += f"- {string}\n"

            conn.close()
            return report

        except Exception as e:
            return f"Error generating report: {e}"

def main():
    print("🔬 AI Reverse Engineering Suite for ProPentestKit")
    print("=" * 60)

    ai_re = AIReverseEngineering()

    # Example usage
    if len(sys.argv) > 1:
        target_file = sys.argv[1]
        print(f"Target: {target_file}")

        # Run comprehensive analysis
        results = ai_re.comprehensive_analysis(target_file)

        # Generate report
        report = ai_re.generate_analysis_report(results["session_id"])

        # Save report
        report_file = Path(f"analysis_report_{results['session_id']}.md")
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(report)

        print(f"📄 Report saved: {report_file}")

    else:
        print("Usage: python ai_reverse_engineering_suite.py <target_file>")
        print("Example: python ai_reverse_engineering_suite.py sample.apk")

if __name__ == "__main__":
    main()