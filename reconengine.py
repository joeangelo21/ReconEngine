#!/usr/bin/env python3
"""recon_engine.py - High-performance async reconnaissance and DOM auditing engine.

Asynchronously resolves subdomains via HTTP/HTTPS, inspects DOM elements for hidden
fields or sensitive disclosures, and attempts simple 403 Forbidden bypasses.
"""
import argparse
import asyncio
import json
import logging
import sys
from bs4 import BeautifulSoup
import aiohttp

# Logging configuration for audit trail
logging.basicConfig(
    filename='recon_activity.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("recon_engine")

class ReconEngine:
    def __init__(self, target, wordlist, timeout=10):
        self.target = target.strip().lower()
        self.wordlist = self._load_wordlist(wordlist)
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.results = {
            'target': self.target,
            'active_subdomains': {}
        }

    def _load_wordlist(self, file_path):
        """Load and sanitize wordlist entries."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                return [line.strip() for line in f if line.strip() and not line.startswith('#')]
        except FileNotFoundError:
            print(f"[!] Error: Wordlist file '{file_path}' not found.")
            sys.exit(1)

    def audit_dom(self, html_content):
        """Inspect DOM elements for hidden inputs, debug comments, and hidden styles."""
        soup = BeautifulSoup(html_content, 'html.parser')
        findings = {
            'hidden_styles': [],
            'hidden_inputs': [],
            'comments': []
        }

        # Find elements using inline display: none styling
        for tag in soup.find_all(style=True):
            style_content = tag['style'].replace(' ', '').lower()
            if 'display:none' in style_content or 'visibility:hidden' in style_content:
                findings['hidden_styles'].append(f"<{tag.name}>: {tag.text[:60].strip()}")

        # Find hidden input fields
        for inp in soup.find_all('input', type='hidden'):
            findings['hidden_inputs'].append({
                'name': inp.get('name', 'unnamed'),
                'value': inp.get('value', '')
            })

        # Find HTML comments that might leak sensitive info
        comments = soup.find_all(string=lambda text: isinstance(text, str) and text.strip().startswith('<!--'))
        for comment in comments[:10]:  # Limit to first 10 comments
            findings['comments'].append(comment.strip()[:100])

        return findings

    async def scan(self):
        """Execute the async reconnaissance scan across all wordlist entries."""
        print(f"[*] Initializing Recon & DOM Audit on target: {self.target}")
        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            semaphore = asyncio.Semaphore(25)  # Concurrency limit
            tasks = [self._check_subdomain(session, sub, semaphore) for sub in self.wordlist]
            await asyncio.gather(*tasks)

        report_file = f'report_{self.target}.json'
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, indent=4)
        print(f"[*] Scan completed. Report successfully saved to {report_file}")

    async def _check_subdomain(self, session, sub, semaphore):
        async with semaphore:
            subdomain = f"{sub}.{self.target}"
            protocols = ['https', 'http']
            
            for proto in protocols:
                url = f"{proto}://{subdomain}"
                headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconEngine/2.0'}

                try:
                    async with session.get(url, headers=headers, allow_redirects=True) as response:
                        if response.status == 200:
                            html = await response.text()
                            dom_audit = self.audit_dom(html)
                            
                            self.results['active_subdomains'][subdomain] = {
                                'url': str(response.url),
                                'status': 200,
                                'dom_audit': dom_audit
                            }
                            logger.info(f"Active subdomain found and audited: {response.url}")
                            break  # If HTTPS succeeds, skip HTTP fallback for this subdomain

                        elif response.status == 403:
                            # Attempt a basic IP spoofing / proxy header bypass
                            headers['X-Forwarded-For'] = '127.0.0.1'
                            async with session.get(url, headers=headers) as bypass_resp:
                                if bypass_resp.status == 200:
                                    html = await bypass_resp.text()
                                    dom_audit = self.audit_dom(html)
                                    self.results['active_subdomains'][subdomain] = {
                                        'url': url,
                                        'status': '200 (Bypassed 403)',
                                        'dom_audit': dom_audit
                                    }
                                    logger.info(f"403 Forbidden bypassed successfully on: {url}")
                                    break
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue  # Silent pass for connection errors, timeouts, or unresolvable domains

def main():
    parser = argparse.ArgumentParser(description="ReconEngine - High-Performance Async Reconnaissance & DOM Auditor")
    parser.add_argument("--target", help="Target domain or IP (e.g., example.com)")
    parser.add_argument("--wordlist", default="subdomains.txt", help="Path to subdomain wordlist file")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds")
    args = parser.parse_args()

    target = args.target
    if not target:
        target = input("[?] Enter target domain or IP: ").strip()

    if not target:
        print("[!] Error: Target cannot be empty.")
        sys.exit(1)

    engine = ReconEngine(target, args.wordlist, timeout=args.timeout)
    try:
        asyncio.run(engine.scan())
    except KeyboardInterrupt:
        print("\n[!] Scan aborted by operator.")
        sys.exit(0)

if __name__ == '__main__':
    main()
