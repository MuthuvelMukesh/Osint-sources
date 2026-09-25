#!/usr/bin/env python3
"""
Domain OSINT Tool
Gather intelligence about domains including WHOIS, DNS records, and subdomains.
"""

import argparse
import json
import requests
import whois
import dns.resolver
from typing import Dict, List
from colorama import Fore, Style, init

init(autoreset=True)


class DomainOSINT:
    def __init__(self, domain: str, config: Dict = None):
        self.domain = domain.lower().strip()
        self.config = config or {}
        self.results = {
            "domain": self.domain,
            "whois": {},
            "dns_records": {},
            "subdomains": [],
            "web_technologies": []
        }

    def get_whois(self) -> Dict:
        """Get WHOIS information"""
        try:
            w = whois.whois(self.domain)
            self.results["whois"] = {
                "registrar": str(w.registrar) if w.registrar else "N/A",
                "creation_date": str(w.creation_date) if w.creation_date else "N/A",
                "expiration_date": str(w.expiration_date) if w.expiration_date else "N/A",
                "name_servers": w.name_servers if w.name_servers else [],
                "status": w.status if w.status else "N/A",
                "emails": w.emails if w.emails else []
            }
            return self.results["whois"]
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not retrieve WHOIS - {e}")
            return {}

    def get_dns_records(self) -> Dict:
        """Get various DNS records"""
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME']
        dns_data = {}
        
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(self.domain, record_type)
                dns_data[record_type] = [str(rdata) for rdata in answers]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                dns_data[record_type] = []
            except Exception as e:
                dns_data[record_type] = [f"Error: {str(e)}"]
        
        self.results["dns_records"] = dns_data
        return dns_data

    def enumerate_subdomains(self) -> List[str]:
        """Enumerate common subdomains"""
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'webmail', 'smtp', 'pop',
            'ns1', 'ns2', 'test', 'dev', 'staging', 'api', 'blog',
            'shop', 'vpn', 'cdn', 'portal', 'support', 'cloud'
        ]
        
        found_subdomains = []
        for subdomain in common_subdomains:
            full_domain = f"{subdomain}.{self.domain}"
            try:
                dns.resolver.resolve(full_domain, 'A')
                found_subdomains.append(full_domain)
            except:
                pass
        
        self.results["subdomains"] = found_subdomains
        return found_subdomains

    def get_passive_subdomains(self) -> List[str]:
        """Fetch passive subdomains from certificate transparency logs (crt.sh)"""
        try:
            url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
            user_agent = self.config.get('settings', {}).get('user_agent', 'OSINT-Platform')
            resp = requests.get(url, timeout=10, headers={'User-Agent': user_agent})
            if resp.status_code == 200:
                data = resp.json()
                subs = set()
                if isinstance(data, list):
                    for item in data:
                        name_val = item.get("name_value", "")
                        for name in name_val.split("\n"):
                            clean = name.strip().lower().lstrip("*.")
                            if clean and (clean == self.domain or clean.endswith(f".{self.domain}")):
                                subs.add(clean)
                self.results["subdomains"] = sorted(list(subs))
                self.results["mode"] = "PASSIVE"
                return self.results["subdomains"]
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: crt.sh passive lookup failed - {e}")
        self.results["subdomains"] = []
        self.results["mode"] = "PASSIVE"
        return []

    def detect_web_technologies(self) -> List[str]:
        """Detect web technologies and frameworks"""
        technologies = []
        try:
            url = f"http://{self.domain}"
            response = requests.get(
                url,
                timeout=10,
                headers={'User-Agent': self.config.get('settings', {}).get('user_agent', 'Mozilla/5.0')},
                allow_redirects=True
            )
            
            # Check headers
            server = response.headers.get('Server', '')
            if server:
                technologies.append(f"Server: {server}")
            
            powered_by = response.headers.get('X-Powered-By', '')
            if powered_by:
                technologies.append(f"Powered by: {powered_by}")
            
            # Check content
            content = response.text.lower()
            frameworks = {
                'WordPress': 'wp-content',
                'Joomla': 'joomla',
                'Drupal': 'drupal',
                'Django': 'csrfmiddlewaretoken',
                'React': 'react',
                'Angular': 'ng-',
                'Vue.js': 'vue',
                'Bootstrap': 'bootstrap'
            }
            
            for framework, indicator in frameworks.items():
                if indicator in content:
                    technologies.append(framework)
            
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not detect technologies - {e}")
        
        self.results["web_technologies"] = list(set(technologies))
        return self.results["web_technologies"]

    def run_all_checks(self):
        """Run all OSINT checks"""
        print(f"{Fore.CYAN}[*] Running Domain OSINT for: {self.domain}")
        print(f"{Fore.CYAN}{'='*60}")
        
        # WHOIS
        print(f"{Fore.YELLOW}[*] Retrieving WHOIS information...")
        whois_data = self.get_whois()
        if whois_data:
            print(f"    {Fore.GREEN}✓ WHOIS data retrieved")
            print(f"    Registrar: {whois_data.get('registrar', 'N/A')}")
            print(f"    Created: {whois_data.get('creation_date', 'N/A')}")
            print(f"    Expires: {whois_data.get('expiration_date', 'N/A')}")
        else:
            print(f"    {Fore.YELLOW}No WHOIS data available")
        
        # DNS Records
        print(f"\n{Fore.YELLOW}[*] Retrieving DNS records...")
        dns_data = self.get_dns_records()
        for record_type, records in dns_data.items():
            if records and not any('Error' in str(r) for r in records):
                print(f"    {Fore.GREEN}{record_type}: {', '.join(records[:3])}")
        
        # Subdomains
        print(f"\n{Fore.YELLOW}[*] Enumerating subdomains...")
        subdomains = self.enumerate_subdomains()
        if subdomains:
            print(f"    {Fore.GREEN}✓ Found {len(subdomains)} subdomains:")
            for subdomain in subdomains[:10]:
                print(f"      - {subdomain}")
        else:
            print(f"    {Fore.YELLOW}No common subdomains found")
        
        # Web Technologies
        print(f"\n{Fore.YELLOW}[*] Detecting web technologies...")
        technologies = self.detect_web_technologies()
        if technologies:
            print(f"    {Fore.GREEN}✓ Detected technologies:")
            for tech in technologies:
                print(f"      - {tech}")
        else:
            print(f"    {Fore.YELLOW}No technologies detected")
        
        print(f"{Fore.CYAN}{'='*60}")
        return self.results


def load_config():
    """Load configuration from config.json"""
    try:
        with open('config.json', 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"{Fore.YELLOW}Warning: config.json not found. Using defaults.")
        return {}


def main():
    parser = argparse.ArgumentParser(description='Domain OSINT Tool')
    parser.add_argument('--domain', '-d', required=True, help='Target domain')
    parser.add_argument('--output', '-o', help='Output file (JSON format)')
    args = parser.parse_args()
    
    config = load_config()
    osint = DomainOSINT(args.domain, config)
    results = osint.run_all_checks()
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n{Fore.GREEN}[✓] Results saved to {args.output}")


if __name__ == '__main__':
    main()
