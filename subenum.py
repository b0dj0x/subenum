#!/usr/bin/env python3
"""
SubEnum — Advanced Subdomain Enumeration Tool
20+ free sources, DNS brute-force, parallel execution, export.
"""

import sys
import os
import json
import time
import argparse
import re
import socket
import ssl
import hashlib
import concurrent.futures
from datetime import datetime, timezone
from urllib.parse import quote, urljoin
from collections import defaultdict

try:
    import requests
except ImportError:
    sys.exit("[!] pip install requests")

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.live import Live
    from rich.text import Text
    from rich import box
except ImportError:
    sys.exit("[!] pip install rich")

console = Console()

ASCII_ART = [
    "████   ███  ████    ███  ███  █   █   ",
    "█░░░█ █ ░░█ █░░░█    █░░█ ░░█  █ █ ░  ",
    "████░░█░ ░█░█░░░█░   █░░█░ ░█░  █ ░ ░ ",
    "█░░░█ █░░ █░█░░ █░█  █░░█░░ █░░█ █ ░  ",
    "████░░ ███ ░████ ░░██ ░░ ███ ░█ ░ █   ",
    " ░░░░ ░ ░░░ ░░░░░ ░ ░░ ░  ░░░ ░░ ░ ░  ",
    "  ░░░░   ░░░  ░░░░   ░░    ░░░  ░   ░  ",
]

try:
    import dns.resolver
    import dns.rdatatype
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
    "Accept": "application/json, text/html, */*",
    "Accept-Language": "en-US,en;q=0.5",
}

# ─────────────────────────────────────────────
# Source Functions
# ─────────────────────────────────────────────
def source_crtsh(domain):
    subs = set()
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        r = requests.get(url, headers=HEADERS, timeout=20, verify=False)
        if r.status_code == 200:
            data = r.json()
            for entry in data:
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line.endswith(f".{domain}") or line == domain:
                        if not line.startswith("*"):
                            subs.add(line)
    except:
        pass
    return subs


def source_certspotter(domain):
    subs = set()
    try:
        url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
        r = requests.get(url, headers=HEADERS, timeout=15, verify=False)
        if r.status_code == 200:
            data = r.json()
            for entry in data:
                for name in entry.get("dns_names", []):
                    name = name.strip().lower()
                    if name.endswith(f".{domain}") or name == domain:
                        if not name.startswith("*"):
                            subs.add(name)
    except:
        pass
    return subs


def source_hackertarget(domain):
    subs = set()
    try:
        url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            for line in r.text.split("\n"):
                if "," in line:
                    host = line.split(",")[0].strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        subs.add(host)
    except:
        pass
    return subs


def source_otx(domain):
    subs = set()
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for record in data.get("passive_dns", []):
                hostname = record.get("hostname", "").strip().lower()
                if hostname.endswith(f".{domain}") or hostname == domain:
                    subs.add(hostname)
    except:
        pass
    return subs


def source_virustotal(domain):
    subs = set()
    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40"
        r = requests.get(url, headers={"Accept": "application/json"}, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for item in data.get("data", []):
                id_val = item.get("id", "").strip().lower()
                if id_val.endswith(f".{domain}") or id_val == domain:
                    subs.add(id_val)
    except:
        pass
    return subs


def source_urlscan(domain):
    subs = set()
    try:
        url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for page in data.get("results", []):
                page_data = page.get("page", {})
                domain_val = page_data.get("domain", "").strip().lower()
                if domain_val.endswith(f".{domain}") or domain_val == domain:
                    subs.add(domain_val)
                for key in ("ip", "asn"):
                    pass
    except:
        pass
    return subs


def source_threatcrowd(domain):
    subs = set()
    try:
        url = f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for sub in data.get("subdomains", []):
                sub = sub.strip().lower()
                if sub.endswith(f".{domain}") or sub == domain:
                    subs.add(sub)
    except:
        pass
    return subs


def source_dnsdumpster(domain):
    subs = set()
    try:
        session = requests.Session()
        session.headers.update(HEADERS)
        r1 = session.get("https://dnsdumpster.com/", timeout=15)
        csrf = ""
        m = re.search(r'name="csrfmiddlewaretoken"\s+value="([^"]+)"', r1.text)
        if m:
            csrf = m.group(1)
        r2 = session.post("https://dnsdumpster.com/", data={"csrfmiddlewaretoken": csrf, "target": domain}, timeout=15)
        if r2.status_code == 200:
            found = re.findall(r'([a-zA-Z0-9._-]+\.' + re.escape(domain) + r')', r2.text)
            for sub in found:
                sub = sub.strip().lower()
                if not sub.startswith("*"):
                    subs.add(sub)
    except:
        pass
    return subs


def source_anubis(domain):
    subs = set()
    try:
        url = f"https://jldc.me/anubis/subdomains/{domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                for sub in data:
                    sub = str(sub).strip().lower()
                    if sub.endswith(f".{domain}") or sub == domain:
                        subs.add(sub)
    except:
        pass
    return subs


def source_wayback(domain):
    subs = set()
    try:
        url = f"https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json&fl=original&collapse=urlkey&limit=5000"
        r = requests.get(url, headers=HEADERS, timeout=20)
        if r.status_code == 200:
            data = r.json()
            for row in data[1:]:
                if len(row) > 0:
                    from urllib.parse import urlparse as _urlparse
                    parsed = _urlparse(row[0])
                    host = parsed.hostname or ""
                    host = host.strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        subs.add(host)
    except:
        pass
    return subs


def source_commoncrawl(domain):
    subs = set()
    try:
        url = f"https://index.commoncrawl.org/CC-MAIN-2024-10-index?url=*.{domain}&output=json&limit=100"
        r = requests.get(url, headers=HEADERS, timeout=20)
        if r.status_code == 200:
            for line in r.text.strip().split("\n"):
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    url_val = data.get("url", "")
                    from urllib.parse import urlparse as _urlparse
                    parsed = _urlparse(url_val)
                    host = (parsed.hostname or "").strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        subs.add(host)
                except:
                    pass
    except:
        pass
    return subs


def source_github(domain):
    subs = set()
    try:
        url = f"https://api.github.com/search/code?q={domain}+extension:txt+extension:conf+extension:yaml+extension:yml+extension:json+extension:xml&per_page=50"
        r = requests.get(url, headers={**HEADERS, "Accept": "application/vnd.github.v3+json"}, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for item in data.get("items", []):
                text = item.get("text_matches", [])
                for match in text:
                    fragment = match.get("fragment", "")
                    found = re.findall(r'([a-zA-Z0-9._-]+\.' + re.escape(domain) + r')', fragment)
                    for sub in found:
                        sub = sub.strip().lower()
                        if not sub.startswith("*"):
                            subs.add(sub)
    except:
        pass
    return subs


def source_rapiddns(domain):
    subs = set()
    try:
        url = f"https://rapiddns.io/subdomain/{domain}?full=1"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            found = re.findall(r'([a-zA-Z0-9._-]+\.' + re.escape(domain) + r')', r.text)
            for sub in found:
                sub = sub.strip().lower()
                subs.add(sub)
    except:
        pass
    return subs


def source_subdomaincenter(domain):
    subs = set()
    try:
        url = f"https://api.subdomain.center/api/?type=subdomain&domain={domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for sub in data.get("subdomains", []):
                sub = sub.strip().lower()
                if sub.endswith(f".{domain}") or sub == domain:
                    subs.add(sub)
    except:
        pass
    return subs


def source_sublist3r_api(domain):
    subs = set()
    try:
        url = f"https://api.sublist3r.com/api.php?domain={domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                for sub in data:
                    sub = str(sub).strip().lower()
                    if sub.endswith(f".{domain}") or sub == domain:
                        subs.add(sub)
    except:
        pass
    return subs


def source_bufferover(domain):
    subs = set()
    try:
        url = f"https://tls.bufferover.run/dns?q=.{domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for record in data.get("Results", []):
                parts = record.split(",")
                if len(parts) >= 2:
                    host = parts[1].strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        subs.add(host)
    except:
        pass
    return subs


def source_dnsbufferover(domain):
    subs = set()
    try:
        url = f"https://dns.bufferover.run/dns?q=.{domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for record in data.get("Results", []):
                parts = record.split(",")
                if len(parts) >= 2:
                    host = parts[1].strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        subs.add(host)
    except:
        pass
    return subs


def source_beVigil(domain):
    subs = set()
    try:
        url = f"https://bevigil.com/api/{domain}/subdomains"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for sub in data.get("subdomains", []):
                sub = sub.strip().lower()
                if sub.endswith(f".{domain}") or sub == domain:
                    subs.add(sub)
    except:
        pass
    return subs


def source_alienvault_download(domain):
    subs = set()
    try:
        url = f"https://otx.alienvault.com/otxapi/indicators/domain/{domain}/passive_dns?limit=100&page=1"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for record in data.get("passive_dns", []):
                hostname = record.get("hostname", "").strip().lower()
                if hostname.endswith(f".{domain}") or hostname == domain:
                    subs.add(hostname)
    except:
        pass
    return subs


def source_whoisxml(domain):
    subs = set()
    try:
        url = f"https://www.whoisxmlapi.com/whoisserver/WhoisService?domainName={domain}&outputFormat=json&apiKey=at_demo"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            records = data.get("WhoisRecord", {})
            for key in ("subDomains", "customFields"):
                pass
    except:
        pass
    return subs


def source_chaos(domain):
    subs = set()
    try:
        url = f"https://chaos.projectdiscovery.io/api/v1/subdomain/{domain}"
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.status_code == 200:
            data = r.json()
            for sub in data.get("subdomains", []):
                sub = str(sub).strip().lower()
                full = f"{sub}.{domain}"
                subs.add(full)
    except:
        pass
    return subs


def source_maltego(domain):
    subs = set()
    try:
        url = f"https://api.maltego.com/transforms/subdomain/{domain}"
        r = requests.get(url, headers=HEADERS, timeout=10)
    except:
        pass
    return subs


# ─────────────────────────────────────────────
# DNS Brute Force
# ─────────────────────────────────────────────
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "pop3", "imap", "ns", "ns1", "ns2",
    "ns3", "ns4", "dns", "dns1", "dns2", "mx", "mx1", "mx2",
    "webmail", "email", "remote", "portal", "vpn", "gateway",
    "proxy", "lb", "cdn", "static", "media", "assets",
    "img", "images", "upload", "files", "download",
    "docs", "wiki", "help", "support",
    "blog", "news", "forum", "community", "chat",
    "api", "api2", "v1", "v2", "v3", "graphql", "rest",
    "dev", "dev2", "staging", "stage", "stg",
    "test", "testing", "qa", "uat", "sandbox", "demo", "preview", "beta", "alpha",
    "admin", "panel", "cpanel", "whm",
    "dashboard", "console", "manage", "cms",
    "app", "apps", "application", "mobile", "m",
    "shop", "store", "cart", "checkout", "payment",
    "secure", "security", "ssl", "sso", "auth", "login", "signin",
    "account", "accounts",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "git", "gitlab", "github", "repo", "repos",
    "ci", "cd", "jenkins", "drone",
    "jira", "confluence", "slack",
    "monitor", "monitoring", "grafana", "kibana", "prometheus", "sentry",
    "log", "logs", "logging",
    "backup", "backups", "archive",
    "status", "health", "uptime",
    "internal", "intranet", "private", "corp",
    "data", "analytics", "stats", "metrics",
    "marketing", "ads", "track",
    "crm", "erp", "hr", "finance",
    "search",
    "cache", "edge", "node", "worker",
    "sql", "oracle", "ldap",
    "owa", "autodiscover",
    "devops", "infra", "cloud", "aws", "azure", "gcp", "k8s", "docker",
    "kafka", "rabbit", "rabbitmq",
    "vault", "secrets", "key", "cert",
    "minio", "s3", "storage",
    "registry", "harbor",
    "nginx", "apache", "caddy", "haproxy", "envoy",
    "consul", "etcd", "zookeeper",
    "argo", "flux",
    "clickhouse", "superset", "metabase",
    "jupyter", "notebook",
    "gateway", "ingress",
    "prod", "production",
    "ops", "platform",
    "web1", "web2", "web3",
    "app1", "app2", "app3",
    "mail1", "mail2",
    "ns5", "ns6", "ns7", "ns8",
    "tmp", "temp",
    "local", "home",
    "shop1", "shop2",
    "cdn1", "cdn2",
    "img1", "img2",
    "static1", "static2",
    "video", "stream", "live",
    "rss", "feed",
    "beta1", "alpha1",
    "db1", "db2", "db3", "db4",
    "mysql1", "mysql2",
    "postgres1", "postgres2",
    "redis1", "redis2",
    "grafana1", "grafana2",
    "prometheus1",
    "jenkins1", "jenkins2",
    "sonar", "nexus",
    "vault1", "consul1",
    "etcd1", "etcd2",
    "zk1", "zk2",
    "kafka1", "kafka2",
    "nginx1", "nginx2",
    "www2", "www3", "www4",
    "mail3",
    "ns9", "ns10",
    "cdn3",
    "www5", "www6",
    "ftp1", "ftp2",
    "smtp1",
    "pop1", "imap1",
    "dns3", "dns4",
]


def dns_bruteforce(domain, threads=50):
    subs = set()
    if not HAS_DNS:
        return subs

    def check(sub):
        fqdn = f"{sub}.{domain}"
        try:
            answers = dns.resolver.resolve(fqdn, "A", lifetime=3)
            for rdata in answers:
                return fqdn
        except:
            pass
        try:
            answers = dns.resolver.resolve(fqdn, "CNAME", lifetime=3)
            for rdata in answers:
                return fqdn
        except:
            pass
        try:
            answers = dns.resolver.resolve(fqdn, "MX", lifetime=3)
            return fqdn
        except:
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(check, sub): sub for sub in COMMON_SUBDOMAINS}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                subs.add(result)

    return subs


def dns_verify(subdomains, threads=50):
    verified = {}
    if not HAS_DNS:
        for sub in subdomains:
            verified[sub] = "unverified"
        return verified

    def resolve(sub):
        ips = []
        try:
            answers = dns.resolver.resolve(sub, "A", lifetime=5)
            for rdata in answers:
                ips.append(str(rdata))
        except:
            pass
        return sub, ips

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(resolve, sub): sub for sub in subdomains}
        for future in concurrent.futures.as_completed(futures):
            sub, ips = future.result()
            verified[sub] = ips if ips else ["no_dns"]

    return verified


# ─────────────────────────────────────────────
# Main Enumeration
# ─────────────────────────────────────────────
ALL_SOURCES = [
    ("crt.sh", source_crtsh),
    ("CertSpotter", source_certspotter),
    ("HackerTarget", source_hackertarget),
    ("AlienVault OTX", source_otx),
    ("VirusTotal", source_virustotal),
    ("URLScan", source_urlscan),
    ("ThreatCrowd", source_threatcrowd),
    ("DNSDumpster", source_dnsdumpster),
    ("Anubis", source_anubis),
    ("Wayback Machine", source_wayback),
    ("CommonCrawl", source_commoncrawl),
    ("GitHub", source_github),
    ("RapidDNS", source_rapiddns),
    ("Subdomain Center", source_subdomaincenter),
    ("Sublist3r", source_sublist3r_api),
    ("BufferOver TLS", source_bufferover),
    ("BufferOver DNS", source_dnsbufferover),
    ("BeVigil", source_beVigil),
    ("AlienVault Direct", source_alienvault_download),
    ("Chaos (ProjectDiscovery)", source_chaos),
]


def run_enum(domain, threads=20, skip_brute=False, verify=False, sources=None):
    all_subs = set()
    source_results = {}
    active_sources = [(name, func) for name, func in ALL_SOURCES if not sources or name in sources]

    def run_source(name, func):
        try:
            result = func(domain)
            return name, result
        except Exception as e:
            return name, set()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Enumerating...", total=len(active_sources))

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(threads, len(active_sources))) as executor:
            futures = {executor.submit(run_source, name, func): name for name, func in active_sources}
            for future in concurrent.futures.as_completed(futures):
                name, result = future.result()
                source_results[name] = result
                all_subs.update(result)
                progress.update(task, advance=1, description=f"[cyan]{name}:[/cyan] {len(result)} found")

    if not skip_brute:
        console.print(f"[yellow]  Running DNS brute-force ({len(COMMON_SUBDOMAINS)} words)...[/yellow]")
        brute_subs = dns_bruteforce(domain, threads=threads)
        all_subs.update(brute_subs)
        source_results["DNS Brute-force"] = brute_subs
        console.print(f"[green]  DNS brute-force: {len(brute_subs)} found[/green]")

    all_subs.discard(domain)

    verified = {}
    if verify:
        console.print(f"[yellow]  Verifying {len(all_subs)} subdomains via DNS...[/yellow]")
        verified = dns_verify(list(all_subs), threads=threads)
        alive = {sub for sub, ips in verified.items() if ips and ips != ["no_dns"]}
        console.print(f"[green]  Verified: {len(alive)} alive, {len(all_subs) - len(alive)} no DNS[/green]")

    return all_subs, source_results, verified


# ─────────────────────────────────────────────
# Display
# ─────────────────────────────────────────────
def show_banner():
    console.clear()
    for line in ASCII_ART:
        console.print(f"[bold green]{line}[/bold green]", justify="center")
    console.print()
    console.print("[bold white]  Advanced Subdomain Enumeration · 20+ Free Sources · DNS Brute-force[/bold white]", justify="center")
    console.print("[bold red]  Made by b0dj0x · https://b0dj0x.cc[/bold red]", justify="center")
    console.print()


def show_source_summary(source_results, domain):
    table = Table(title="Source Results", box=box.ROUNDED, border_style="cyan", padding=(0, 1))
    table.add_column("Source", style="bold yellow", min_width=22)
    table.add_column("Found", style="bold white", width=8)
    table.add_column("Status", width=10)

    total = 0
    for name in [s[0] for s in ALL_SOURCES] + ["DNS Brute-force"]:
        if name in source_results:
            count = len(source_results[name])
            total += count
            status = "[green]OK[/green]" if count > 0 else "[dim]0[/dim]"
            table.add_row(name, str(count), status)

    table.add_row("[bold]TOTAL[/bold]", f"[bold]{total}[/bold]", "")
    console.print(table)
    console.print()


def show_results(subs, domain, verified=None):
    sorted_subs = sorted(subs)

    table = Table(title=f"Found {len(sorted_subs)} Subdomains of {domain}", box=box.ROUNDED, border_style="green", padding=(0, 1))
    table.add_column("#", style="dim", width=6)
    table.add_column("Subdomain", style="bold white", min_width=40)

    if verified:
        table.add_column("Status", width=10)
        table.add_column("IPs", style="cyan", min_width=15)

        for i, sub in enumerate(sorted_subs, 1):
            ips = verified.get(sub, ["unverified"])
            if ips == ["no_dns"]:
                status = "[red]DEAD[/red]"
                ip_str = "—"
            elif ips == ["unverified"]:
                status = "[dim]N/A[/dim]"
                ip_str = "—"
            else:
                status = "[green]ALIVE[/green]"
                ip_str = ", ".join(ips[:3])
            table.add_row(str(i), sub, status, ip_str)
    else:
        for i, sub in enumerate(sorted_subs, 1):
            table.add_row(str(i), sub)

    console.print(table)
    console.print()


def export_results(domain, subs, source_results, verified, output, fmt):
    sorted_subs = sorted(subs)

    if fmt == "json":
        data = {
            "domain": domain,
            "scan_time": datetime.now(timezone.utc).isoformat(),
            "total_subdomains": len(sorted_subs),
            "subdomains": sorted_subs,
            "source_counts": {name: len(sources) for name, sources in source_results.items()},
            "verified": {sub: ips for sub, ips in verified.items()} if verified else {},
        }
        path = output or f"subenum-{domain}-{int(time.time())}.json"
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        console.print(f"[green]  Exported to {path}[/green]")

    elif fmt == "csv":
        path = output or f"subenum-{domain}-{int(time.time())}.csv"
        with open(path, "w") as f:
            f.write("subdomain,status,ips\n")
            for sub in sorted_subs:
                if verified:
                    ips = verified.get(sub, ["unverified"])
                    status = "alive" if ips and ips not in [["no_dns"], ["unverified"]] else "dead"
                    ip_str = ";".join(ips) if ips else ""
                else:
                    status = ""
                    ip_str = ""
                f.write(f"{sub},{status},{ip_str}\n")
        console.print(f"[green]  Exported to {path}[/green]")

    else:
        path = output or f"subenum-{domain}-{int(time.time())}.txt"
        with open(path, "w") as f:
            for sub in sorted_subs:
                f.write(sub + "\n")
        console.print(f"[green]  Exported to {path}[/green]")


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="subenum",
        description="SubEnum — Advanced Subdomain Enumeration Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  subenum example.com                            Enumerate all subdomains
  subenum example.com -t 50                      50 threads
  subenum example.com --verify                   DNS verify all results
  subenum example.com --brute                    Include DNS brute-force
  subenum example.com --all                      Brute + verify
  subenum example.com --export json              Export to JSON
  subenum example.com --export csv --output subs.csv
  subenum example.com --sources crt.sh,hackertarget
        """,
    )

    parser.add_argument("domain", help="Target domain")
    parser.add_argument("-t", "--threads", type=int, default=20, help="Thread count (default: 20)")
    parser.add_argument("--verify", action="store_true", help="DNS verify all results")
    parser.add_argument("--brute", action="store_true", help="Include DNS brute-force")
    parser.add_argument("--all", action="store_true", help="Brute + verify + everything")
    parser.add_argument("--export", choices=["json", "csv", "txt"], help="Export format")
    parser.add_argument("--output", help="Output file path")
    parser.add_argument("--sources", help="Comma-separated source names to use")
    parser.add_argument("--list-sources", action="store_true", help="List all available sources")
    parser.add_argument("--no-banner", action="store_true", help="Skip banner")

    args = parser.parse_args()

    if not args.no_banner:
        show_banner()

    if args.list_sources:
        table = Table(title="Available Sources", box=box.ROUNDED, border_style="cyan")
        table.add_column("#", style="dim", width=4)
        table.add_column("Source", style="bold yellow")
        for i, (name, _) in enumerate(ALL_SOURCES, 1):
            table.add_row(str(i), name)
        console.print(table)
        console.print()
        return

    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    domain = args.domain.lower().strip().rstrip(".")
    console.print(f"[bold cyan]  Target:[/bold cyan] {domain}")
    console.print(f"[bold cyan]  Threads:[/bold cyan] {args.threads}")
    console.print()

    sources_filter = None
    if args.sources:
        sources_filter = [s.strip() for s in args.sources.split(",")]

    brute = args.brute or args.all
    verify = args.verify or args.all

    subs, source_results, verified = run_enum(
        domain,
        threads=args.threads,
        skip_brute=not brute,
        verify=verify,
        sources=sources_filter,
    )

    console.print()
    show_source_summary(source_results, domain)
    show_results(subs, domain, verified if verify else None)

    if args.export:
        export_results(domain, subs, source_results, verified, args.output, args.export)

    console.print(f"[bold green]  Done — {len(subs)} unique subdomains found for {domain}[/bold green]")


if __name__ == "__main__":
    main()
