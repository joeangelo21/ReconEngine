import asyncio
import aiohttp
import json
import argparse
import logging
from bs4 import BeautifulSoup

# Configuração de Logging para auditoria
logging.basicConfig(filename='pentest_activity.log', level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

class ReconEngine:
    def __init__(self, target, wordlist, timeout=10):
        self.target = target
        self.wordlist = self._load_wordlist(wordlist)
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.results = {'domain': target, 'subdomains': {}}

    def _load_wordlist(self, file_path):
        try:
            with open(file_path, 'r') as f:
                return [line.strip() for line in f.readlines()]
        except FileNotFoundError:
            print(f"[!] Erro: Arquivo {file_path} não encontrado.")
            return []

    def audit_dom(self, html_content):
        """Audita elementos escondidos no DOM sem precisar de navegador pesado."""
        soup = BeautifulSoup(html_content, 'html.parser')
        findings = {'ocultos': [], 'hidden_fields': []}
        
        # Procura elementos com display: none via style
        for tag in soup.find_all(style=True):
            if 'display: none' in tag['style']:
                findings['ocultos'].append(f"<{tag.name}>: {tag.text[:50].strip()}")
        
        # Procura campos input hidden
        for inp in soup.find_all('input', type='hidden'):
            findings['hidden_fields'].append(f"Name: {inp.get('name')} | Value: {inp.get('value')}")
            
        return findings

    async def scan(self):
        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            print(f"[*] Iniciando Scan e Auditoria em: {self.target}")
            semaphore = asyncio.Semaphore(20)
            tasks = [self._check_subdomain(session, sub, semaphore) for sub in self.wordlist]
            await asyncio.gather(*tasks)

        with open(f'report_{self.target}.json', 'w') as f:
            json.dump(self.results, f, indent=4)
        print(f"[*] Scan finalizado. Relatório salvo em report_{self.target}.json")

    async def _check_subdomain(self, session, sub, semaphore):
        async with semaphore:
            url = f'http://{sub}.{self.target}'
            headers = {'User-Agent': 'Mozilla/5.0'}
            
            try:
                async with session.get(url, headers=headers) as response:
                    # Auditoria imediata ao encontrar status 200
                    if response.status == 200:
                        html = await response.text()
                        auditoria = self.audit_dom(html)
                        
                        self.results['subdomains'][sub] = {
                            'url': url, 
                            'status': '200',
                            'auditoria': auditoria
                        }
                        logging.info(f"Subdomínio encontrado e auditado: {url}")
                    
                    elif response.status == 403:
                        headers['X-Forwarded-For'] = '127.0.0.1'
                        async with session.get(url, headers=headers) as bypass_resp:
                            if bypass_resp.status == 200:
                                self.results['subdomains'][sub] = {'url': url, 'status': '200 (Bypassed)'}
            except Exception:
                pass # Silencia erros de conexão para manter o log limpo

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="ReconEngine - Auditoria Automatizada")
    parser.add_argument("--target", help="Domínio ou IP do alvo")
    parser.add_argument("--wordlist", default="subdomains.txt")
    args = parser.parse_args()

    # Interface Interativa
    target = args.target
    if not target:
        target = input("[?] Digite o domínio ou IP que deseja escanear: ").strip()

    if not target:
        print("[!] Erro: Você precisa fornecer um alvo.")
        exit()

    engine = ReconEngine(target, args.wordlist)
    asyncio.run(engine.scan())
