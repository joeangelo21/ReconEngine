Ferramenta de enumeração de subdomínios desenvolvida em Python, focada em performance (assíncrona) e automação de técnicas de bypass de WAF.

## 🛠 Funcionalidades
- **Scanner Assíncrono**: Uso de `asyncio` e `aiohttp` para varreduras de alta velocidade.
- **Detecção de WAF**: Identificação automática de Firewalls de Aplicação Web.
- **Automação de Bypass**: Implementação básica de bypass para status 403 (Forbidden) via `X-Forwarded-For`.
- **Auditoria**: Registro detalhado das atividades em arquivo `.log`.

## 🚀 Como utilizar

1. **Instalação das dependências**:
   ```bash
   pip install aiohttp
