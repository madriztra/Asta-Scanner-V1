# AstaScannerV1 🚀

A Python-based web reconnaissance & vulnerability-assessment tool. It gathers
information about a target and runs **non-destructive** vulnerability checks.

> ⚠️ **For authorized security testing and educational use only.** Only scan
> hosts you own or have explicit written permission to test. You are responsible
> for your use of this tool.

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

### Writing your own CMS vuln-check module

Drop a file at `exploit/<cms>.py` that exposes a `run(url, session=None)`
function returning a result dict. The scanner auto-loads it when that CMS is
detected (legacy `run_exploit(url)` is still supported for backward
compatibility).

## Contributing 🤝

Pull requests and issues are welcome.

## License 📄

Licensed under the **MIT License** — see [LICENSE](LICENSE).
