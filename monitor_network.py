import threading
import time
import subprocess
import os
import requests
import json
import logging
from queue import Queue
from collections import defaultdict
from scapy.all import sniff, IP, Ether, TCP

# Configurações
URL_SERVIDOR = os.getenv('LOG_SERVER_URL', 'http://seu_servidor_seguro.onion/receber_log.php')
WHITELIST = ["127.0.0.1"]
MAX_SYNS = 5  # Permite 5 tentativas antes de banir
WINDOW_TIME = 2 # Segundos para a janela de detecção

log_queue = Queue()
# Armazena tentativas: {ip: [tempo1, tempo2, ...]}
syn_attempts = defaultdict(list)
IP_BANNED = set()

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def banir_ip(ip):
    if ip not in IP_BANNED:
        logging.warning(f"AÇÃO DE DEFESA: Banindo {ip} por abuso de conexões.")
        subprocess.run(["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
        IP_BANNED.add(ip)
        log_queue.put({"event": "BAN", "ip": ip, "reason": "Rate limit exceeded"})

def packet_callback(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip_src = packet[IP].src
        
        if ip_src not in WHITELIST and packet[TCP].flags == 'S':
            now = time.time()
            syn_attempts[ip_src].append(now)
            
            # Limpa tentativas antigas
            syn_attempts[ip_src] = [t for t in syn_attempts[ip_src] if now - t < WINDOW_TIME]
            
            if len(syn_attempts[ip_src]) > MAX_SYNS:
                banir_ip(ip_src)

if __name__ == "__main__":
    print("[*] Sentinela ativo - Monitorando SYN floods...")
    sniff(prn=packet_callback, filter="tcp", store=0)
