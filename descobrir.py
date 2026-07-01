import asyncio
import aiohttp
import os
import subprocess
import tempfile
import json
import argparse
import logging
from datetime import datetime

# Configuração de Logging para auditoria (Essencial para seu relatório)
logging.basicConfig(filename='pentest_activity.log', level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

class ReconEngine:
    def __init__(self, target, wordlist, timeout=10):
        self.target = target
        self.wordlist = self._load_wordlist(wordlist)
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.results = {'domain': target, 'subdomains': {}}

    def _load_wordlist(self, file_path):
        with open(file_path, 'r') as f:
            return [line.strip() for line in f.readlines()]

    def detect_waf(self, response):
        waf_headers = ["X-Frame-Options", "X-XSS-Protection", "Strict-Transport-Security"]
        return any(h in response.headers for h in waf_headers)

    async def scan(self):
        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            print(f"[*] Iniciando scan inteligente em: {self.target}")
            semaphore = asyncio.Semaphore(20)
            
            tasks = [self._check_subdomain(session, sub, semaphore) for sub in self.wordlist]
            await asyncio.gather(*tasks)

        with open(f'report_{self.target}.json', 'w') as f:
            json.dump(self.results, f, indent=4)

    async def _check_subdomain(self, session, sub, semaphore):
        async with semaphore:
            url = f'http://{sub}.{self.target}'
            headers = {'User-Agent': 'Mozilla/5.0'}
            
            try:
                async with session.get(url, headers=headers) as response:
                    # Lógica de WAF e Bypass
                    if self.detect_waf(response):
                        logging.warning(f"WAF detectado em {url}. Aplicando delay de segurança.")
                        await asyncio.sleep(10)
                    
                    if response.status == 200:
                        self.results['subdomains'][sub] = {'url': url, 'status': '200'}
                    
                    elif response.status == 403:
                        logging.info(f"403 detectado em {url}. Tentando bypass...")
                        headers['X-Forwarded-For'] = '127.0.0.1'
                        async with session.get(url, headers=headers) as bypass_resp:
                            if bypass_resp.status == 200:
                                self.results['subdomains'][sub] = {'url': url, 'status': '200 (Bypassed)'}
            except Exception as e:
                logging.error(f"Erro ao acessar {url}: {e}")

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--wordlist", default="subdomains.txt")
    args = parser.parse_args()

    engine = ReconEngine(args.target, args.wordlist)
    asyncio.run(engine.scan())
