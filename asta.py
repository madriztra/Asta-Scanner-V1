#!/usr/bin/env python3
"""AstaScannerV1 - Python-based web reconnaissance & vulnerability assessment tool.

For authorized security testing and educational use only. Only scan targets you
own or have explicit written permission to test.
"""

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import dns.resolver
import requests
import urllib3
from termcolor import cprint

try:  # optional dependency
    import nmap
except ImportError:  # pragma: no cover - handled at runtime
    nmap = None

try:  # optional dependency
    import whois
except ImportError:  # pragma: no cover - handled at runtime
    whois = None

# Disable SSL warnings (scanning often targets hosts with self-signed certs)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VERSION = "1.1.0"
REQUEST_TIMEOUT = 10
MAX_WORKERS = 15
USER_AGENT = f"AstaScannerV1/{VERSION} (+security-research)"
IMPORTANT_PORTS = "21,22,23,25,53,80,110,143,443,3306,8080"

ADMIN_PATHS = [
    "admin", "administrator", "wp-admin", "admin/login", "login", "cpanel",
    "adminpanel", "login.php", "admin.php", "panel.php", "dashboard.php",
    "adminpanel.php", "cpanel.php", "admin/", "administrator/", "adminpanel/",
    "controlpanel", "panel", "adminlogin", "dashboard", "manage", "admin_control",
]

CMS_SIGNATURES = {
    "wordpress": ["wp-content", "wp-includes", "/wp-json"],
    "joomla": ["Joomla!", "/media/jui/", "com_content"],
    "drupal": ["Drupal", "sites/all", "drupal.settings"],
    "laravel": ["Laravel", "laravel_session", "csrf-token"],
    "nextjs": ["Next.js", "__NEXT_DATA__", "/_next/"],
    "codeigniter": ["CodeIgniter", "ci_session"],
}

# Response headers that commonly leak the underlying technology stack.
FINGERPRINT_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-Generator",
    "X-Drupal-Cache", "X-Varnish", "Via", "X-Runtime",
]

# Security headers whose absence is worth flagging.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS tidak diset (risiko downgrade/MITM).",
    "Content-Security-Policy": "CSP tidak diset (risiko XSS/injeksi).",
    "X-Frame-Options": "X-Frame-Options tidak diset (risiko clickjacking).",
    "X-Content-Type-Options": "X-Content-Type-Options tidak diset (MIME sniffing).",
    "Referrer-Policy": "Referrer-Policy tidak diset.",
    "Permissions-Policy": "Permissions-Policy tidak diset.",
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def banner():
    try:
        import pyfiglet

        cprint(pyfiglet.figlet_format("AstaScannerV1"), "cyan")
    except Exception:
        cprint("=== AstaScannerV1 ===", "cyan")
    cprint(f"Created by Madriztra  |  v{VERSION}", "cyan")
    cprint("For authorized security testing only.\n", "magenta")


def build_session() -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    session.verify = False
    return session


def normalize_base_url(target: str, protocol: str) -> str:
    protocol = (protocol or "").strip().lower()
    if protocol not in {"http", "https"}:
        raise ValueError("Protokol harus 'http' atau 'https'.")
    target = target.strip()
    # Strip any scheme the user may have pasted into the target.
    if "://" in target:
        target = target.split("://", 1)[1]
    target = target.rstrip("/")
    if not target:
        raise ValueError("Target tidak boleh kosong.")
    return f"{protocol}://{target}/"


def hostname_from(value: str) -> str:
    """Extract a bare hostname from a URL or raw host string."""
    if "://" in value:
        return urlparse(value).hostname or value
    return value.split("/", 1)[0]


# --------------------------------------------------------------------------- #
# Recon modules — each returns a JSON-serialisable result for the report.
# --------------------------------------------------------------------------- #
def whois_info(domain, report):
    cprint(f"\n[INFO] WHOIS Information for {domain}:", "yellow")
    if whois is None:
        cprint("[!] modul python-whois tidak terpasang. Lewati WHOIS.", "red")
        report["whois"] = {"error": "python-whois not installed"}
        return
    try:
        result = whois.whois(domain)
        cprint(result, "green")
        report["whois"] = {k: str(v) for k, v in dict(result).items()}
    except Exception as exc:
        cprint(f"[!] WHOIS error: {exc}", "red")
        report["whois"] = {"error": str(exc)}


def dns_lookup(domain, report):
    cprint(f"\n[INFO] DNS Lookup for {domain}:", "yellow")
    records = {}
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answers = dns.resolver.resolve(domain, record_type)
            values = [r.to_text() for r in answers]
            records[record_type] = values
            for value in values:
                cprint(f"  {record_type}: {value}", "green")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except Exception as exc:
            cprint(f"[!] DNS {record_type} error: {exc}", "red")
    if not records:
        cprint("[!] Tidak ada DNS record yang ditemukan.", "yellow")
    report["dns"] = records


def fetch_main_page(session, url, report):
    """Fetch the target once and reuse the response for several checks."""
    cprint(f"\n[INFO] Mengambil halaman utama {url}", "yellow")
    try:
        response = session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        cprint(f"[+] Status: {response.status_code} | Final URL: {response.url}", "green")
        report["http"] = {
            "status_code": response.status_code,
            "final_url": response.url,
        }
        return response
    except requests.RequestException as exc:
        cprint(f"[!] Gagal mengambil halaman: {exc}", "red")
        report["http"] = {"error": str(exc)}
        return None


def detect_framework(response, report):
    cprint("\n[INFO] Mendeteksi CMS/Framework:", "yellow")
    if response is None:
        report["cms"] = None
        return None

    text = response.text
    headers_blob = " ".join(f"{k}: {v}" for k, v in response.headers.items())
    haystack = text + " " + headers_blob

    for cms_name, markers in CMS_SIGNATURES.items():
        if any(marker in haystack for marker in markers):
            cprint(f"[+] Detected: {cms_name.title()}", "green")
            report["cms"] = cms_name
            return cms_name

    cprint("[!] CMS/Framework tidak terdeteksi.", "yellow")
    report["cms"] = None
    return None


def fingerprint_headers(response, report):
    cprint("\n[INFO] Technology fingerprint (response headers):", "yellow")
    if response is None:
        report["fingerprint"] = {}
        return
    found = {}
    for header in FINGERPRINT_HEADERS:
        if header in response.headers:
            value = response.headers[header]
            found[header] = value
            cprint(f"  {header}: {value}", "green")
    if not found:
        cprint("[!] Tidak ada header teknologi yang terekspos (bagus).", "yellow")
    report["fingerprint"] = found


def security_headers_audit(response, report):
    cprint("\n[INFO] Audit security headers:", "yellow")
    if response is None:
        report["security_headers"] = {}
        return
    missing = {}
    for header, message in SECURITY_HEADERS.items():
        if header not in response.headers:
            missing[header] = message
            cprint(f"  [!] {message}", "red")
        else:
            cprint(f"  [+] {header}: {response.headers[header]}", "green")
    report["security_headers"] = {"missing": missing}


def check_robots_and_sitemap(session, base_url, report):
    cprint("\n[INFO] Memeriksa robots.txt & sitemap.xml:", "yellow")
    results = {}
    for path in ("robots.txt", "sitemap.xml"):
        url = urljoin(base_url, path)
        try:
            resp = session.get(url, timeout=REQUEST_TIMEOUT)
            if resp.status_code == 200 and resp.text.strip():
                cprint(f"[+] Ditemukan: {url}", "green")
                results[path] = {"status": 200, "length": len(resp.text)}
                if path == "robots.txt":
                    for line in resp.text.splitlines():
                        if line.lower().startswith(("disallow", "allow", "sitemap")):
                            cprint(f"    {line.strip()}", "cyan")
            else:
                results[path] = {"status": resp.status_code}
        except requests.RequestException as exc:
            results[path] = {"error": str(exc)}
    report["robots_sitemap"] = results


def _probe_path(session, base_url, path):
    url = urljoin(base_url, path)
    try:
        response = session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=False)
        return url, response.status_code
    except requests.RequestException as exc:
        return url, f"error: {exc}"


def find_admin_panels(session, base_url, report):
    cprint(f"\n[INFO] Mencari admin panel di {base_url}", "yellow")
    found = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(_probe_path, session, base_url, path): path
            for path in ADMIN_PATHS
        }
        for future in as_completed(futures):
            url, status = future.result()
            if status == 200:
                cprint(f"[+] Admin Panel ditemukan: {url}", "green")
                found.append({"url": url, "status": 200})
            elif status in (401, 403):
                cprint(f"[!] Terproteksi ({status}): {url}", "yellow")
                found.append({"url": url, "status": status})
            elif status in (301, 302):
                cprint(f"[~] Redirect ({status}): {url}", "cyan")
    if not found:
        cprint("[!] Tidak ada admin panel yang terdeteksi.", "yellow")
    report["admin_panels"] = found


def nmap_scan(domain, report):
    cprint(f"\n[INFO] Nmap scan untuk {domain}", "yellow")
    if nmap is None:
        cprint("[!] modul python-nmap tidak terpasang. Lewati scan nmap.", "red")
        report["nmap"] = {"error": "python-nmap not installed"}
        return
    if shutil.which("nmap") is None:
        cprint("[!] binary nmap tidak ditemukan di sistem. Lewati scan nmap.", "red")
        report["nmap"] = {"error": "nmap binary not found"}
        return
    try:
        scanner = nmap.PortScanner()
        scanner.scan(domain, IMPORTANT_PORTS)
        results = {}
        for host in scanner.all_hosts():
            cprint(f"[+] Host: {host} ({scanner[host].hostname()})", "green")
            host_ports = {}
            for proto in scanner[host].all_protocols():
                for port in scanner[host][proto].keys():
                    state = scanner[host][proto][port]["state"]
                    cprint(f"  - Port {port}/{proto}: {state}", "cyan")
                    host_ports[f"{port}/{proto}"] = state
            results[host] = host_ports
        report["nmap"] = results
    except Exception as exc:
        cprint(f"[!] Nmap error: {exc}", "red")
        report["nmap"] = {"error": str(exc)}


def run_nuclei_scan(url, report):
    cprint(f"\n[INFO] Menjalankan nuclei scan untuk {url}", "yellow")
    if shutil.which("nuclei") is None:
        cprint("[!] nuclei tidak ditemukan di sistem. Lewati scan nuclei.", "red")
        report["nuclei"] = {"error": "nuclei binary not found"}
        return
    try:
        proc = subprocess.run(
            ["nuclei", "-u", url, "-silent"],
            capture_output=True,
            text=True,
            timeout=600,
        )
        output = proc.stdout.strip()
        if output:
            cprint(output, "green")
        report["nuclei"] = {"output": output, "returncode": proc.returncode}
    except subprocess.TimeoutExpired:
        cprint("[!] Nuclei scan timeout.", "red")
        report["nuclei"] = {"error": "timeout"}
    except Exception as exc:
        cprint(f"[!] Nuclei error: {exc}", "red")
        report["nuclei"] = {"error": str(exc)}


def auto_exploit(session, url, cms_name, report):
    cprint(f"\n[INFO] Menjalankan vuln-check modul untuk {url}", "yellow")
    if not cms_name:
        cprint("[!] CMS tidak diketahui, lewati vuln-check otomatis.", "red")
        report["exploit"] = {"skipped": "cms unknown"}
        return

    exploit_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exploit")
    exploit_path = os.path.join(exploit_dir, f"{cms_name.lower()}.py")
    if not os.path.isfile(exploit_path):
        cprint(f"[!] Belum ada modul untuk CMS {cms_name}.", "magenta")
        report["exploit"] = {"skipped": f"no module for {cms_name}"}
        return

    try:
        spec = importlib.util.spec_from_file_location("exploit_module", exploit_path)
        if not spec or not spec.loader:
            cprint(f"[!] Gagal memuat modul: {exploit_path}", "red")
            report["exploit"] = {"error": "cannot load spec"}
            return

        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        # Accept either run() (new convention) or run_exploit() (legacy).
        handler = getattr(module, "run", None) or getattr(module, "run_exploit", None)
        if handler is None:
            cprint(f"[!] Modul {cms_name} tidak punya fungsi run()/run_exploit().", "red")
            report["exploit"] = {"error": "no entrypoint"}
            return

        # Pass the shared session when the module accepts it, else fall back.
        try:
            result = handler(url, session=session)
        except TypeError:
            result = handler(url)
        report["exploit"] = {"cms": cms_name, "result": result}
    except Exception as exc:
        cprint(f"[!] Vuln-check error: {exc}", "red")
        report["exploit"] = {"error": str(exc)}


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def confirm_authorization(assume_yes: bool) -> bool:
    if assume_yes:
        return True
    cprint(
        "[?] Konfirmasi: kamu punya izin sah untuk melakukan scan terhadap target ini? (y/N): ",
        "magenta",
    )
    answer = input().strip().lower()
    return answer in {"y", "yes"}


def run_scan(args):
    banner()

    target = args.target or input("[?] Domain/IP target: ").strip()
    protocol = args.protocol or input("[?] Pilih protokol (http/https): ").strip()

    try:
        base_url = normalize_base_url(target, protocol)
    except ValueError as exc:
        cprint(f"[!] Input error: {exc}", "red")
        return 1

    host = hostname_from(base_url)

    if not confirm_authorization(args.yes):
        cprint("[!] Scan dibatalkan (tidak ada konfirmasi otorisasi).", "red")
        return 1

    session = build_session()
    report = {
        "target": host,
        "base_url": base_url,
        "scanner": f"AstaScannerV1 v{VERSION}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    whois_info(host, report)
    dns_lookup(host, report)

    response = fetch_main_page(session, base_url, report)
    cms_name = detect_framework(response, report)
    fingerprint_headers(response, report)
    security_headers_audit(response, report)
    check_robots_and_sitemap(session, base_url, report)
    find_admin_panels(session, base_url, report)

    if not args.no_nmap:
        nmap_scan(host, report)
    if not args.no_nuclei:
        run_nuclei_scan(base_url, report)
    if not args.no_exploit:
        auto_exploit(session, base_url, cms_name, report)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False, default=str)
            cprint(f"\n[+] Laporan disimpan ke {args.output}", "green")
        except OSError as exc:
            cprint(f"[!] Gagal menyimpan laporan: {exc}", "red")

    cprint("\n[+] Scan selesai.", "cyan")
    return 0


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="asta.py",
        description="AstaScannerV1 - web recon & vulnerability assessment tool "
        "(authorized testing only).",
    )
    parser.add_argument("-t", "--target", help="Domain atau IP target.")
    parser.add_argument(
        "-p", "--protocol", choices=["http", "https"], help="Protokol target."
    )
    parser.add_argument("-o", "--output", help="Simpan laporan JSON ke file.")
    parser.add_argument(
        "-y", "--yes", action="store_true",
        help="Lewati prompt konfirmasi otorisasi (nyatakan kamu berwenang).",
    )
    parser.add_argument("--no-nmap", action="store_true", help="Lewati scan nmap.")
    parser.add_argument("--no-nuclei", action="store_true", help="Lewati scan nuclei.")
    parser.add_argument(
        "--no-exploit", action="store_true", help="Lewati vuln-check modul CMS."
    )
    parser.add_argument("--version", action="version", version=f"AstaScannerV1 {VERSION}")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        return run_scan(args)
    except KeyboardInterrupt:
        cprint("\n[!] Dibatalkan oleh pengguna.", "red")
        return 130


if __name__ == "__main__":
    sys.exit(main())
