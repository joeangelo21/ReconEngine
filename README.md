ReconEngine

A high-performance, asynchronous reconnaissance and DOM auditing engine built in Python. ReconEngine rapidly discovers active subdomains via HTTP/HTTPS, inspects DOM elements for hidden inputs, debug comments, and hidden styles, and attempts automatic heuristic bypasses for 403 Forbidden restrictions.
Architecture

The project features a clean, asynchronous architecture designed for speed and reliability:

    recon_engine.py (Core Engine):

        Asynchronous subdomain enumeration using aiohttp and asyncio with configurable concurrency semaphores.

        Smart protocol resolution: checks HTTPS first with an automatic fallback to HTTP.

        Built-in heuristic bypass for 403 Forbidden responses via X-Forwarded-For header manipulation.

        DOM auditing via BeautifulSoup to extract hidden fields, invisible elements, and sensitive HTML comments.

Prerequisites & Dependencies

    Operating System: Linux (WSL/Native) or macOS/Windows.

    Interpreter: Python 3.8+

    Essential Python Packages: aiohttp, beautifulsoup4

Install required dependencies:
Bash

pip install aiohttp beautifulsoup4

Usage
1. Run Reconnaissance Scan

Execute the script by providing a target domain and a wordlist:
Bash

python3 recon_engine.py --target example.com --wordlist subdomains.txt

2. Available Command-Line Options

    --target: Target domain or IP address (e.g., example.com). If omitted, an interactive prompt will ask for it.

    --wordlist: Path to the subdomain wordlist file (default: subdomains.txt).

    --timeout: HTTP request timeout in seconds (default: 10).

Output

The engine automatically generates a comprehensive JSON report named report_<target>.json containing active subdomains, resolved URLs, status codes, and detailed DOM audit findings. Audit activity is also logged locally to recon_activity.log.
License

Distributed under the MIT License. Feel free to contribute, audit, and expand the project.
