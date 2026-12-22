"""Network evidence, kept apart by where it comes from.

Three sources are read: the network section that CAPE builds from the packet capture, the network API
calls of the sample's processes, and URL strings that merely appear somewhere in the report. Only the
first two show that a destination was contacted.
"""

import json
import re
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).parent
P = json.loads((HERE / "patterns.json").read_text(encoding="utf-8"))
TRUSTED = tuple(json.loads((HERE / "filters.json").read_text(encoding="utf-8"))["trusted_domains"]["suffixes"])
LOCAL = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
HOST = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z]{2,}")
EXECUTABLE = tuple(P["executable_extensions"])


def trusted(host):
    return any(host == s or host.endswith("." + s) for s in TRUSTED)


def public_ip(value):
    """Return the address in normal form, or None for anything that is not a routable address."""
    try:
        ip = ip_address(str(value).strip())
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or any(ip in n for n in LOCAL):
        return None
    return None if str(ip) == "255.255.255.255" else str(ip)


def suffix_match(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


def network_data(raw, processes=()):
    net = raw.get("network") if isinstance(raw.get("network"), dict) else {}
    ips, domains, urls, trusted_urls, connections, requests = set(), set(), set(), set(), {}, []
    seen = {"network_section": 0, "api_calls": 0}

    def add_host(value, source):
        host = str(value or "").lower().strip().rstrip(".")
        ip = public_ip(host)
        if ip:
            ips.add(ip)
        elif HOST.fullmatch(host) and not trusted(host):
            domains.add(host)
        else:
            return
        seen[source] += 1

    def add_connection(ip, port, source, process=""):
        ip = public_ip(ip)
        if ip:
            ips.add(ip)
            seen[source] += 1
            if port:
                connections.setdefault(f"{ip}:{port}", {"to": f"{ip}:{port}", "port": port, "source": source, "process": process})

    def add_url(url, source, verb=""):
        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            return
        if not host:
            return
        if trusted(host):
            trusted_urls.add(url)
            return
        urls.add(url)
        add_host(host, source)
        requests.append({"url": url, "verb": verb, "source": source})

    # 1. The network section (packet capture).
    for h in net.get("hosts") or []:
        add_host(h.get("ip") if isinstance(h, dict) else h, "network_section")
    for d in (net.get("domains") or []) + (net.get("dns") or []):
        if isinstance(d, dict):
            add_host(d.get("ip"), "network_section")
            d = d.get("domain") or d.get("request")
        add_host(d, "network_section")
    for kind in ("tcp", "udp"):
        for c in net.get(kind) or []:
            if isinstance(c, dict):
                add_connection(c.get("dst"), c.get("dport"), "network_section")
    for kind in ("http", "http_ex", "https_ex"):
        for h in net.get(kind) or []:
            if isinstance(h, dict):
                uri = str(h.get("uri") or "")
                if not uri.startswith("http") and h.get("host"):
                    uri = ("https" if kind == "https_ex" else "http") + f"://{h['host']}{h.get('path') or uri}"
                add_url(uri, "network_section", str(h.get("method") or ""))
    icmp = {public_ip(c.get("dst")) for c in net.get("icmp") or [] if isinstance(c, dict)} - {None}
    ips |= icmp

    # 2. Network API calls of the sample's processes.
    for p in processes:
        for e in p.events:
            api = e["api"]
            if api == "Connect":
                add_connection(e.get("ip"), e.get("port"), "api_calls", p.name)
            elif api == "ResolveHost":
                add_host(e.get("host"), "api_calls")
            elif api in ("InternetConnect", "WinHttpConnect"):
                add_host(e.get("host"), "api_calls")
                add_connection(e.get("host"), e.get("port"), "api_calls", p.name)
            elif api in ("HttpOpenRequest", "WinHttpOpenRequest") and e.get("host"):
                port = e.get("port")
                scheme = "https" if e.get("secure") else "http"
                where = e["host"] if port in (None, 0, 80, 443) else f"{e['host']}:{port}"
                add_url(f"{scheme}://{where}{e.get('path') or '/'}", "api_calls", e.get("verb", ""))
            elif api in ("InternetOpenUrl", "DownloadToFile", "WinHttpProxyLookup") and e.get("url"):
                add_url(e["url"], "api_calls")

    # 3. URL strings anywhere else in the report. They are indicators, not proof of contact.
    text = json.dumps({k: raw.get(k) for k in ("behavior", "network", "CAPE", "dropped")})
    found = sorted(set(u.rstrip(".,;)'") for u in re.findall(r'https?://[^"\\\s<>]+', text, re.I)))
    strings = set()
    for i, url in enumerate(found):
        if i + 1 < len(found) and found[i + 1].startswith(url):
            continue  # a shorter copy logged while the string was being built
        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            continue
        if not (HOST.fullmatch(host) or public_ip(host)) or host.endswith("virustotal.com"):
            continue
        if trusted(host):
            trusted_urls.add(url)
        elif url not in urls and url.rstrip("/") not in {u.rstrip("/") for u in urls}:
            strings.add(url)

    limit = lambda items, n=30: sorted(items)[:n]
    data = {
        "urls": limit(urls, 20),
        "url_strings": limit(strings, 20),
        "trusted_urls": limit(trusted_urls, 20),
        "domains": limit(domains),
        "ips": limit(ips),
        "connections": sorted(connections.values(), key=lambda c: c["to"])[:30],
        "http_requests": requests[:20],
        "has_network_section": bool(net),
        "network_evidence": {**seen, "url_strings": len(strings), "destinations": len(ips), "icmp_destinations": len(icmp)},
    }
    return data


def network_behaviours(data):
    """Findings in the same form as behaviours.py, built from the contacted destinations only."""
    out = []
    add = lambda name, detail: out.append({"name": name, "detail": str(detail)[:300], "process": "", "count": 1})
    show = lambda items: "; ".join(list(items)[:3]) + (f" (and {len(items) - 3} more)" if len(items) > 3 else "")
    evidence = data["network_evidence"]
    if data["connections"] or data["urls"] or data["domains"] or data["ips"]:
        where = [c["to"] for c in data["connections"]] or data["domains"] or data["ips"]
        source = "packet capture" if evidence["network_section"] else "API calls"
        add("Outbound connection", f"Contacted {show(where)} (seen in {source})")
    if data["http_requests"]:
        add("HTTP request", show([f"{r['verb']} {r['url']}".strip() for r in data["http_requests"]]))
    odd = [c["to"] for c in data["connections"] if c["port"] not in P["common_ports"]]
    if odd:
        add("Connection on an uncommon port", show(odd))
    if evidence["destinations"] >= P["limits"]["many_destinations"]:
        add("Many destinations", f"{evidence['destinations']} different addresses contacted")
    if evidence["icmp_destinations"]:
        add("ICMP traffic", f"{evidence['icmp_destinations']} address(es) pinged")
    hosts = data["domains"]
    for name, suffixes in (
        ("External IP lookup", P["ip_lookup_domains"]),
        ("Dynamic DNS domain", P["dynamic_dns_suffixes"]),
        ("Web service contacted", P["web_service_domains"]),
    ):
        hits = [h for h in hosts if suffix_match(h, suffixes)]
        if hits:
            add(name, show(hits))
    downloads = [u for u in data["urls"] if urlparse(u).path.lower().endswith(EXECUTABLE)]
    if downloads:
        add("Executable download", show(downloads))
    return out
