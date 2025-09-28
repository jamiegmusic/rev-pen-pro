#!/usr/bin/env python3
"""
SearchSploit Integration for ProPentestKit
Exploit database search for vulnerability research
"""

import os
import sys
import json
import requests
import re
from datetime import datetime
from pathlib import Path

class SearchSploitIntegration:
    def __init__(self, base_dir=None):
        self.base_dir = base_dir or os.path.dirname(os.path.dirname(__file__))
        self.output_dir = os.path.join(self.base_dir, "scans", "searchsploit")
        os.makedirs(self.output_dir, exist_ok=True)

        # ExploitDB CVE Search API
        self.exploitdb_api = "https://www.exploit-db.com/api/v1/search/"

    def search_exploits(self, query, output_format="json"):
        """Search for exploits using ExploitDB API"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = os.path.join(self.output_dir, f"exploits_{query.replace(' ', '_')}_{timestamp}.json")

        try:
            print(f"[SEARCH] Searching ExploitDB for: {query}")

            # Use ExploitDB web search API
            url = f"https://www.exploit-db.com/search"
            params = {
                "q": query,
                "type": "remote"  # Can be: remote, local, webapps, papers
            }

            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            }

            response = requests.get(url, params=params, headers=headers, timeout=30)

            # Parse HTML response (simplified)
            exploits = self._parse_exploitdb_response(response.text, query)

            # Save results
            results = {
                "query": query,
                "timestamp": timestamp,
                "exploits_found": len(exploits),
                "exploits": exploits
            }

            with open(output_file, 'w') as f:
                json.dump(results, f, indent=2)

            print(f"[SUCCESS] Found {len(exploits)} potential exploits for {query}")
            print(f"[SAVE] Results saved to: {output_file}")

            return output_file

        except Exception as e:
            print(f"[ERROR] SearchSploit query failed: {e}")
            return None

    def _parse_exploitdb_response(self, html_content, query):
        """Parse ExploitDB search results from HTML"""
        exploits = []

        # Simple regex patterns to extract exploit info
        patterns = {
            "title": r'<td>(.*?)</td>',
            "id": r'exploits/(\d+)',
            "date": r'(\d{4}-\d{2}-\d{2})'
        }

        # This is a simplified parser - in production you'd use BeautifulSoup
        lines = html_content.split('\n')
        for line in lines:
            if 'exploits/' in line and query.lower() in line.lower():
                # Extract basic exploit info
                exploit_id_match = re.search(r'exploits/(\d+)', line)
                if exploit_id_match:
                    exploit_id = exploit_id_match.group(1)
                    exploits.append({
                        "id": exploit_id,
                        "title": f"Exploit #{exploit_id} related to {query}",
                        "url": f"https://www.exploit-db.com/exploits/{exploit_id}",
                        "source": "exploitdb",
                        "relevance": "high" if query.lower() in line.lower() else "medium"
                    })

        return exploits[:10]  # Limit to top 10 results

    def search_cve(self, cve_id):
        """Search for exploits by CVE ID"""
        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"

        return self.search_exploits(cve_id)

    def search_software(self, software_name, version=None):
        """Search for exploits by software name and version"""
        query = software_name
        if version:
            query += f" {version}"

        return self.search_exploits(query)

    def generate_report(self, output_file):
        """Generate a readable report from search results"""
        try:
            with open(output_file, 'r') as f:
                data = json.load(f)

            report_file = output_file.replace('.json', '_report.txt')

            with open(report_file, 'w') as f:
                f.write(f"SearchSploit Report for: {data['query']}\n")
                f.write("=" * 50 + "\n\n")
                f.write(f"Search Date: {data['timestamp']}\n")
                f.write(f"Exploits Found: {data['exploits_found']}\n\n")

                for i, exploit in enumerate(data['exploits'], 1):
                    f.write(f"{i}. {exploit['title']}\n")
                    f.write(f"   ID: {exploit['id']}\n")
                    f.write(f"   URL: {exploit['url']}\n")
                    f.write(f"   Relevance: {exploit['relevance']}\n\n")

            print(f"[REPORT] Report generated: {report_file}")
            return report_file

        except Exception as e:
            print(f"[ERROR] Report generation failed: {e}")
            return None

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python searchsploit_integration.py <search_query>")
        print("Examples:")
        print("  python searchsploit_integration.py 'apache 2.4'")
        print("  python searchsploit_integration.py CVE-2021-44228")
        sys.exit(1)

    query = sys.argv[1]

    searchsploit = SearchSploitIntegration()
    output_file = searchsploit.search_exploits(query)

    if output_file:
        searchsploit.generate_report(output_file)