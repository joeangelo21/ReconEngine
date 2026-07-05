<p align="center">
  <h1 align="center">🛡️ SENTINELA IDS</h1>
  <p align="center"><strong>O seu firewall local automatizado e sistema de detecção de intrusão com resposta ativa.</strong></p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python">
  <img src="https://img.shields.io/badge/Security-IDS%2FIPS-red?style=for-the-badge&logo=securityscorecard">
  <img src="https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge">
</p>

---

### 🔍 O que é o Sentinela?
O **Sentinela** não é apenas um monitor de rede. Ele foi desenvolvido para atuar como uma sentinela silenciosa em seu servidor, detectando padrões agressivos de *Port Scans* e tentativas de conexão maliciosas. Ele toma a decisão que um administrador não teria tempo de tomar: **bloqueia o atacante instantaneamente**.

### ⚡ Por que usar o Sentinela?
*   **Defesa Automatizada:** Integração direta com `iptables`. Detectou um scan? O IP é banido antes do segundo pacote.
*   **Performance Real:** Escrito com foco em baixo consumo de recursos, utilizando `scapy` para manipulação de pacotes em tempo real.
*   **Inteligência de Limites:** Implementa *Rate Limiting* inteligente para evitar que scans rápidos passem pela sua rede.
*   **Segurança por Design:** Uso de variáveis de ambiente para telemetria, mantendo sua infraestrutura privada protegida.

---

### 🛠 Instalação Rápida

```bash
# Clone o projeto
git clone [https://github.com/seu-usuario/SentinelaIDS.git](https://github.com/seu-usuario/SentinelaIDS.git)
cd SentinelaIDS

# Instale as dependências
pip install -r requirements.txt
🚀 ExecutandoPara colocar o Sentinela em modo de vigília, execute com privilégios de root:Bashsudo LOG_SERVER_URL='[http://seu-servidor.onion/log](http://seu-servidor.onion/log)' python3 monitor_network.py
🛡️ Nível de OperaçãoMóduloFunçãoStatusScannerCaptura SYN Packets✅ AtivoDefesaBloqueio via Iptables✅ AtivoLogEnvio via API/JSON✅ Ativo⚠️ AVISO LEGAL: Esta ferramenta é voltada exclusivamente para fins educacionais e auditoria de segurança em ambientes controlados. O uso indevido contra alvos não autorizados é ilegal.
