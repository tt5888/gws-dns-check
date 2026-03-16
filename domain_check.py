#!/usr/bin/env python3
"""Domain information lookup tool.

Looks up domain registrar, DNS servers, MX, SPF, DKIM, DMARC records.
"""

import sys
import dns.resolver
import whois


def get_whois_info(domain):
    """Get registrar and name servers from WHOIS."""
    try:
        w = whois.whois(domain)
        registrar = w.registrar or "N/A"
        name_servers = w.name_servers or []
        if isinstance(name_servers, str):
            name_servers = [name_servers]
        # Normalize to lowercase and deduplicate
        name_servers = sorted(set(ns.lower().rstrip(".") for ns in name_servers))
        return registrar, name_servers
    except Exception as e:
        return f"Error: {e}", []


def query_dns(domain, rdtype):
    """Query DNS records, return list of strings."""
    try:
        answers = dns.resolver.resolve(domain, rdtype)
        return [rdata.to_text() for rdata in answers]
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return ["[Domain does not exist]"]
    except Exception:
        return []


def get_ns_provider(name_servers):
    """Guess DNS hosting provider from NS hostnames."""
    providers = {
        "google": "Google Cloud DNS",
        "googledomains": "Google Domains",
        "cloudflare": "Cloudflare",
        "awsdns": "Amazon Route 53",
        "azure-dns": "Microsoft Azure DNS",
        "domaincontrol": "GoDaddy",
        "registrar-servers": "Namecheap",
        "hichina": "Alibaba Cloud (HiChina)",
        "dnsv5": "DNSPod (Tencent Cloud)",
        "dnspod": "DNSPod (Tencent Cloud)",
        "ns.namebrightdns": "Namebright",
        "dynect": "Oracle Dyn",
        "ultradns": "Neustar UltraDNS",
        "akamai": "Akamai",
        "digitalocean": "DigitalOcean",
        "linode": "Linode (Akamai)",
        "vultr": "Vultr",
        "he.net": "Hurricane Electric",
        "gandi": "Gandi",
        "ovh": "OVH",
        "hostgator": "HostGator",
        "bluehost": "Bluehost",
        "dreamhost": "DreamHost",
        "name-services": "Enom",
        "worldnic": "Network Solutions",
    }
    ns_joined = " ".join(name_servers).lower()
    for keyword, provider in providers.items():
        if keyword in ns_joined:
            return provider
    return "Unknown / Self-hosted"


def get_spf(domain):
    """Extract SPF record from TXT records."""
    txt_records = query_dns(domain, "TXT")
    for txt in txt_records:
        cleaned = txt.strip('"')
        if cleaned.startswith("v=spf1"):
            return cleaned
    return None


def get_dmarc(domain):
    """Get DMARC record."""
    records = query_dns(f"_dmarc.{domain}", "TXT")
    for txt in records:
        cleaned = txt.strip('"')
        if cleaned.startswith("v=DMARC1"):
            return cleaned
    return None


def get_dkim(domain):
    """Try common DKIM selectors."""
    selectors = [
        "google", "default", "selector1", "selector2",
        "k1", "k2", "s1", "s2", "dkim", "mail",
        "mandrill", "everlytickey1", "everlytickey2",
        "cm", "protonmail", "protonmail2", "protonmail3",
        "sig1", "smtp", "ses",
    ]
    found = []
    for sel in selectors:
        qname = f"{sel}._domainkey.{domain}"
        results = query_dns(qname, "TXT")
        if results and "[Domain does not exist]" not in results:
            for r in results:
                cleaned = r.strip('"')
                found.append((sel, cleaned))
        # Also try CNAME (many providers use CNAME for DKIM)
        cnames = query_dns(qname, "CNAME")
        if cnames and "[Domain does not exist]" not in cnames:
            for r in cnames:
                found.append((sel, f"CNAME -> {r}"))
    return found


def print_section(title, content):
    """Print a formatted section."""
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}")
    if isinstance(content, list):
        if not content:
            print("  (none found)")
        for item in content:
            print(f"  {item}")
    else:
        print(f"  {content or '(none found)'}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python domain_check.py <domain>")
        print("Example: python domain_check.py aceraicloud.com")
        sys.exit(1)

    domain = sys.argv[1].strip().lower().rstrip(".")

    print(f"\n{'#' * 60}")
    print(f"  Domain Info Lookup: {domain}")
    print(f"{'#' * 60}")

    # 1. WHOIS - Registrar & Name Servers
    registrar, name_servers = get_whois_info(domain)
    print_section("Domain Registrar", registrar)

    # 2. DNS Servers
    ns_records = query_dns(domain, "NS")
    ns_list = sorted(r.rstrip(".").lower() for r in ns_records)
    provider = get_ns_provider(ns_list or name_servers)
    print_section("DNS Name Servers", ns_list or name_servers)
    print(f"  --> DNS Provider (estimated): {provider}")

    # 3. MX Records
    mx_records = query_dns(domain, "MX")
    mx_sorted = sorted(mx_records)
    print_section("MX Records", mx_sorted)

    # 4. SPF
    spf = get_spf(domain)
    print_section("SPF Record", spf)

    # 5. DKIM
    dkim_results = get_dkim(domain)
    print(f"\n{'=' * 60}")
    print(f"  DKIM Records (common selectors)")
    print(f"{'=' * 60}")
    if not dkim_results:
        print("  (none found with common selectors)")
    for sel, value in dkim_results:
        print(f"  Selector: {sel}")
        print(f"  Value: {value}")
        print()

    # 6. DMARC
    dmarc = get_dmarc(domain)
    print_section("DMARC Record", dmarc)

    print()


if __name__ == "__main__":
    main()
