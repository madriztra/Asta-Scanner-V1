import importlib.util
import os
import shutil
import subprocess

import dns.resolver
import nmap
import pyfiglet
import requests
import urllib3
import whois
from termcolor import cprint
from urllib.parse import urljoin

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REQUEST_TIMEOUT = 10
IMPORTANT_PORTS = '21,22,23,25,53,80,110,143,443,3306,8080'
ADMIN_PATHS = [
    'admin', 'administrator', 'wp-admin', 'admin/login', 'login', 'cpanel',
    'adminpanel', 'login.php', 'admin.php', 'panel.php', 'dashboard.php',
    'adminpanel.php', 'cpanel.php', 'admin/', 'administrator/', 'adminpanel/',
    'controlpanel', 'panel', 'adminlogin', 'dashboard', 'manage', 'admin_control'
]


def banner():
    ascii_banner = pyfiglet.figlet_format("AstaScannerV1")
    cprint(ascii_banner, 'cyan')
    cprint("Created by Madriztra", 'cyan')


def normalize_base_url(target: str, protocol: str) -> str:
    protocol = protocol.strip().lower()
    if protocol not in {"http", "https"}:
        raise ValueError("Protokol harus 'http' atau 'https'.")
    return f"{protocol}://{target.strip().rstrip('/')}/"


def whois_info(domain):
    cprint(f"\n[INFO] WHOIS Information for {domain}:", 'yellow')
    try:
        result = whois.whois(domain)
        cprint(result, 'green')
    except Exception as exc:
        cprint(f"[!] WHOIS error: {exc}", 'red')


def dns_lookup(domain):
    cprint(f"\n[INFO] DNS Lookup for {domain}:", 'yellow')
    try:
        answers = dns.resolver.resolve(domain, 'A')
        for rdata in answers:
            cprint(f"IP: {rdata}", 'green')
    except Exception as exc:
        cprint(f"[!] DNS Error: {exc}", 'red')


def detect_framework(url):
    cprint(f"\n[INFO] Detecting CMS/Framework for {url}:", 'yellow')
    signatures = {
        'wordpress': 'wp-content',
        'joomla': 'Joomla!',
        'drupal': 'Drupal',
        'laravel': 'Laravel',
        'nextjs': 'Next.js',
        'codeigniter': 'CodeIgniter',
    }

    try:
        response = requests.get(url, verify=False, timeout=REQUEST_TIMEOUT)
        text = response.text
        for cms_name, marker in signatures.items():
            if marker in text:
                cprint(f"[+] Detected: {cms_name.title()}", 'green')
                return cms_name
        cprint("[!] CMS/Framework tidak terdeteksi.", 'yellow')
    except requests.RequestException as exc:
        cprint(f"[!] CMS detection error: {exc}", 'red')

    return None


def find_admin_panels(base_url):
    cprint(f"\n[INFO] Mencari admin panel di {base_url}", 'yellow')

    for path in ADMIN_PATHS:
        url = urljoin(base_url, path)
        try:
            response = requests.get(url, verify=False, timeout=REQUEST_TIMEOUT)
            if response.status_code == 200:
                cprint(f"[+] Admin Panel ditemukan: {url}", 'green')
            elif response.status_code == 403:
                cprint(f"[!] Admin Panel ditemukan, tapi akses ditolak: {url}", 'yellow')
        except requests.RequestException as exc:
            cprint(f"[!] Error scanning {url}: {exc}", 'red')


def nmap_scan(domain):
    cprint(f"\n[INFO] Nmap scan untuk {domain}", 'yellow')

    if shutil.which("nmap") is None:
        cprint("[!] nmap tidak ditemukan di sistem. Lewati scan nmap.", 'red')
        return

    try:
        scanner = nmap.PortScanner()
        scanner.scan(domain, IMPORTANT_PORTS)

        for host in scanner.all_hosts():
            cprint(f"[+] Host: {host} ({scanner[host].hostname()})", 'green')
            for proto in scanner[host].all_protocols():
                for port in scanner[host][proto].keys():
                    state = scanner[host][proto][port]['state']
                    cprint(f" - Port {port}/{proto}: {state}", 'cyan')
    except Exception as exc:
        cprint(f"[!] Nmap error: {exc}", 'red')


def run_nuclei_scan(url):
    cprint(f"\n[INFO] Menjalankan nuclei scan untuk {url}", 'yellow')

    if shutil.which("nuclei") is None:
        cprint("[!] nuclei tidak ditemukan di sistem. Lewati scan nuclei.", 'red')
        return

    try:
        subprocess.run(["nuclei", "-u", url], check=True)
    except subprocess.CalledProcessError as exc:
        cprint(f"[!] Nuclei scan gagal: {exc}", 'red')
    except Exception as exc:
        cprint(f"[!] Nuclei error: {exc}", 'red')


def auto_exploit(url, cms_name=None):
    cprint(f"\n[INFO] Menjalankan auto exploit untuk {url}", 'yellow')
    if not cms_name:
        cprint("[!] CMS tidak diketahui, lewati exploit otomatis", 'red')
        return

    exploit_path = f"exploit/{cms_name.lower()}.py"
    if not os.path.isfile(exploit_path):
        cprint(f"[!] Belum ada exploit untuk CMS {cms_name}", 'magenta')
        return

    try:
        spec = importlib.util.spec_from_file_location("exploit_module", exploit_path)
        if not spec or not spec.loader:
            cprint(f"[!] Gagal memuat exploit module: {exploit_path}", 'red')
            return

        exploit_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(exploit_module)

        if not hasattr(exploit_module, "run"):
            cprint(f"[!] Exploit {cms_name} tidak punya fungsi run(url)", 'red')
            return

        exploit_module.run(url)
    except Exception as exc:
        cprint(f"[!] Auto exploit error: {exc}", 'red')


def main():
    banner()
    target = input("[?] Domain/IP target: ").strip()
    protocol = input("[?] Pilih protokol (http/https): ").strip()

    if not target:
        cprint("[!] Target tidak boleh kosong.", 'red')
        return

    try:
        base_url = normalize_base_url(target, protocol)
    except ValueError as exc:
        cprint(f"[!] Input error: {exc}", 'red')
        return

    whois_info(target)
    dns_lookup(target)
    cms_name = detect_framework(base_url)
    find_admin_panels(base_url)
    nmap_scan(target)
    run_nuclei_scan(base_url)
    auto_exploit(base_url, cms_name)


if __name__ == "__main__":
    main()
