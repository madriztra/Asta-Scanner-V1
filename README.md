# AstaScannerV1 🚀

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-active-brightgreen)

A Python-based web reconnaissance & vulnerability-assessment tool. It gathers
information about a target and runs **non-destructive** vulnerability checks,
then exports a machine-readable JSON report.

> ⚠️ **For authorized security testing and educational use only.** Only scan
> hosts you own or have explicit written permission to test. You are solely
> responsible for how you use this tool.

## Installation ⚙️

1. **Clone the project**:

    ```bash
    git clone https://github.com/madriztra/Asta-Scanner-V1.git
    cd Asta-Scanner-V1
    ```

2. **(Optional) Create and activate a virtual environment**:

    - **Linux/macOS**:

      ```bash
      python3 -m venv venv
      source venv/bin/activate
      ```

    - **Windows**:

      ```bash
      python -m venv venv
      venv\Scripts\activate
      ```

3. **Install dependencies**:

    ```bash
    pip install -r requirements.txt
    ```

   `nmap` (the binary) and `nuclei` are optional — the scanner skips those
   modules gracefully if they are not installed.

## Usage 💻

**Interactive mode:**

```bash
python asta.py
```

**Non-interactive / automation mode:**

```bash
python asta.py -t example.com -p https -y -o report.json
```

| Flag | Description |
|------|-------------|
| `-t, --target`   | Domain or IP target |
| `-p, --protocol` | `http` or `https` |
| `-o, --output`   | Save a JSON report to a file |
| `-y, --yes`      | Skip the authorization confirmation prompt |
| `--no-nmap`      | Skip the nmap port scan |
| `--no-nuclei`    | Skip the nuclei scan |
| `--no-exploit`   | Skip the CMS vuln-check modules |
| `--version`      | Print the version |

### Example output

```text
[INFO] DNS Lookup for example.com:
  A: 93.184.216.34
  MX: 0 .
  TXT: "v=spf1 -all"

[INFO] Mendeteksi CMS/Framework:
[+] Detected: Wordpress

[INFO] Audit security headers:
  [!] HSTS tidak diset (risiko downgrade/MITM).
  [!] CSP tidak diset (risiko XSS/injeksi).

[INFO] Mencari admin panel di http://target/
[+] Admin Panel ditemukan: http://target/wp-admin
[!] Terproteksi (403): http://target/admin
```

## Features 🎯

1. **WHOIS Information** — domain ownership & registration data.
2. **DNS Lookup** — resolves `A`, `AAAA`, `MX`, `NS`, `TXT`, and `CNAME` records.
3. **CMS/Framework Detection** — WordPress, Joomla, Drupal, Laravel, Next.js,
   CodeIgniter (matched against body **and** response headers).
4. **Technology Fingerprint** — extracts tech-leaking response headers
   (`Server`, `X-Powered-By`, …).
5. **Security Headers Audit** — flags missing HSTS, CSP, X-Frame-Options, etc.
6. **robots.txt / sitemap.xml** — discovers disallowed paths and sitemaps.
7. **Admin Panel Finder** — concurrent probing of common admin URLs.
8. **Nmap Scan** — open-port discovery for common services.
9. **Nuclei Scan** — template-based vulnerability scanning.
10. **CMS Vuln-Checks** — per-CMS **non-destructive** probes (version
    disclosure, exposed `.env`, user enumeration, verbose errors, …).
11. **JSON Report** — full machine-readable output via `-o`.

## Project structure 📁

```text
Asta-Scanner-V1/
├── asta.py            # main scanner & orchestration
├── requirements.txt   # Python dependencies
├── exploit/           # per-CMS non-destructive vuln-check modules
│   ├── wordpress.py
│   ├── joomla.py
│   ├── drupal.py
│   ├── laravel.py
│   └── codeigniter.py
└── README.md
```

### Writing your own CMS vuln-check module

Drop a file at `exploit/<cms>.py` that exposes a `run(url, session=None)`
function returning a result dict. The scanner auto-loads it when that CMS is
detected (legacy `run_exploit(url)` is still supported for backward
compatibility).

```python
# exploit/mycms.py
import requests
from termcolor import cprint

def run(url, session=None):
    http = session or requests
    findings = []
    # ... non-destructive checks ...
    return {"cms": "mycms", "findings": findings}
```

## Roadmap 🗺️

- [ ] HTML/Markdown report export (in addition to JSON)
- [ ] Subdomain enumeration
- [ ] Configurable wordlists for the admin-panel finder
- [ ] More CMS vuln-check modules

## Contributing 🤝

Pull requests and issues are welcome. Please keep CMS modules
**non-destructive** (detection only).

## Disclaimer ⚖️

This project is provided for educational purposes and authorized security
testing. The authors are not responsible for any misuse or damage caused by
this tool. Always obtain proper authorization before scanning any target.

## License 📄

Licensed under the **MIT License** — see [LICENSE](LICENSE).
