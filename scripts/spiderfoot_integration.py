#!/usr/bin/env python3
"""
SpiderFoot Integration for ProPentestKit
OSINT reconnaissance wrapper for enhanced intelligence gathering
"""

import os
import sys
import json
import subprocess
from datetime import datetime
from pathlib import Path

class SpiderFootIntegration:
    def __init__(self, base_dir=None):
        self.base_dir = base_dir or os.path.dirname(os.path.dirname(__file__))
        self.spiderfoot_path = os.path.join(self.base_dir, "spiderfoot")
        self.output_dir = os.path.join(self.base_dir, "scans", "spiderfoot")
        os.makedirs(self.output_dir, exist_ok=True)

    def run_scan(self, target, scan_type="standard"):
        """Run SpiderFoot scan with specified configuration"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = os.path.join(self.output_dir, f"{target}_{scan_type}_{timestamp}.json")

        # Define scan modules by type
        scan_modules = {
            "light": "IP_ADDRESS,INTERNETNAME,DNS_A",
            "standard": "IP_ADDRESS,INTERNETNAME,DNS_A,DNS_MX,WHOIS_DOMAIN,SUBDOMAIN",
            "comprehensive": "ALL"
        }

        modules = scan_modules.get(scan_type, scan_modules["standard"])

        cmd = [
            sys.executable,
            os.path.join(self.spiderfoot_path, "sfcli.py"),
            "-s", target,
            "-t", modules,
            "-o", "json"
        ]

        try:
            print(f"🕷️ Running SpiderFoot scan on {target} ({scan_type} mode)")
            result = subprocess.run(cmd, capture_output=True, text=True, cwd=self.spiderfoot_path)

            # Save output
            with open(output_file, 'w') as f:
                if result.stdout:
                    f.write(result.stdout)
                else:
                    f.write(json.dumps({"error": result.stderr, "target": target}))

            print(f"✅ SpiderFoot scan completed: {output_file}")
            return output_file

        except Exception as e:
            print(f"❌ SpiderFoot scan failed: {e}")
            return None

    def parse_results(self, output_file):
        """Parse SpiderFoot JSON results"""
        try:
            with open(output_file, 'r') as f:
                data = json.load(f)

            findings = []
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        findings.append({
                            "type": item.get("type", "unknown"),
                            "value": item.get("data", ""),
                            "source": "spiderfoot",
                            "confidence": item.get("confidence", 100)
                        })

            return findings

        except Exception as e:
            print(f"❌ Failed to parse SpiderFoot results: {e}")
            return []

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python spiderfoot_integration.py <target> [scan_type]")
        sys.exit(1)

    target = sys.argv[1]
    scan_type = sys.argv[2] if len(sys.argv) > 2 else "standard"

    spider = SpiderFootIntegration()
    output_file = spider.run_scan(target, scan_type)

    if output_file:
        findings = spider.parse_results(output_file)
        print(f"📊 Found {len(findings)} intelligence items")
        for finding in findings[:5]:  # Show first 5
            print(f"  - {finding['type']}: {finding['value'][:50]}...")