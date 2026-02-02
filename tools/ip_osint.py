#!/usr/bin/env python3
"""
IP Address OSINT Tool
Gather intelligence about IP addresses including geolocation and reputation.
"""

import argparse
import json
import requests
import socket
from typing import Dict
from colorama import Fore, Style, init

init(autoreset=True)


class IPOSINT:
    def __init__(self, ip: str, config: Dict = None):
        self.ip = ip.strip()
        self.config = config or {}
        self.results = {
            "ip": self.ip,
            "geolocation": {},
            "reverse_dns": None,
            "asn": {},
            "ports": []
        }

    def get_geolocation(self) -> Dict:
        """Get IP geolocation using free API"""
        try:
            # Using ip-api.com (free, no key required)
            response = requests.get(
                f'http://ip-api.com/json/{self.ip}',
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                if data['status'] == 'success':
                    self.results["geolocation"] = {
                        "country": data.get('country', 'N/A'),
                        "country_code": data.get('countryCode', 'N/A'),
                        "region": data.get('regionName', 'N/A'),
                        "city": data.get('city', 'N/A'),
                        "zip": data.get('zip', 'N/A'),
                        "lat": data.get('lat', 'N/A'),
                        "lon": data.get('lon', 'N/A'),
                        "timezone": data.get('timezone', 'N/A'),
                        "isp": data.get('isp', 'N/A'),
                        "org": data.get('org', 'N/A'),
                        "as": data.get('as', 'N/A')
                    }
                    return self.results["geolocation"]
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not get geolocation - {e}")
        
        return {}

    def get_reverse_dns(self) -> str:
        """Get reverse DNS for IP"""
        try:
            hostname = socket.gethostbyaddr(self.ip)[0]
            self.results["reverse_dns"] = hostname
            return hostname
        except socket.herror:
            self.results["reverse_dns"] = "No PTR record"
            return "No PTR record"
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not get reverse DNS - {e}")
            return "Error"

    def check_common_ports(self) -> list:
        """Check common ports (basic scan)"""
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 8080, 8443]
        open_ports = []
        
        print(f"{Fore.YELLOW}[*] Scanning common ports (this may take a moment)...")
        
        for port in common_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((self.ip, port))
            if result == 0:
                open_ports.append(port)
                print(f"    {Fore.GREEN}Port {port}: Open")
            sock.close()
        
        self.results["ports"] = open_ports
        return open_ports

    def get_shodan_info(self) -> Dict:
        """Get Shodan information (requires API key)"""
        api_key = self.config.get('api_keys', {}).get('shodan', '')
        if not api_key or api_key == 'YOUR_SHODAN_API_KEY':
            print(f"{Fore.YELLOW}Info: Shodan API key not configured, skipping Shodan check")
            return {}

        try:
            response = requests.get(
                f'https://api.shodan.io/shodan/host/{self.ip}?key={api_key}',
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    "ports": data.get('ports', []),
                    "vulns": data.get('vulns', []),
                    "hostnames": data.get('hostnames', []),
                    "os": data.get('os', 'N/A'),
                    "services": [s.get('product', 'Unknown') for s in data.get('data', [])]
                }
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not get Shodan data - {e}")
        
        return {}

    def run_all_checks(self):
        """Run all OSINT checks"""
        print(f"{Fore.CYAN}[*] Running IP OSINT for: {self.ip}")
        print(f"{Fore.CYAN}{'='*60}")
        
        # Geolocation
        print(f"{Fore.YELLOW}[*] Retrieving geolocation...")
        geo = self.get_geolocation()
        if geo:
            print(f"    {Fore.GREEN}✓ Location: {geo.get('city', 'N/A')}, {geo.get('country', 'N/A')}")
            print(f"    ISP: {geo.get('isp', 'N/A')}")
            print(f"    Organization: {geo.get('org', 'N/A')}")
            print(f"    Coordinates: {geo.get('lat', 'N/A')}, {geo.get('lon', 'N/A')}")
        else:
            print(f"    {Fore.YELLOW}Geolocation not available")
        
        # Reverse DNS
        print(f"\n{Fore.YELLOW}[*] Checking reverse DNS...")
        hostname = self.get_reverse_dns()
        if hostname and hostname != "No PTR record":
            print(f"    {Fore.GREEN}✓ Hostname: {hostname}")
        else:
            print(f"    {Fore.YELLOW}{hostname}")
        
        # Port scan
        print(f"\n{Fore.YELLOW}[*] Scanning common ports...")
        ports = self.check_common_ports()
        if ports:
            print(f"    {Fore.GREEN}✓ Found {len(ports)} open ports: {', '.join(map(str, ports))}")
        else:
            print(f"    {Fore.YELLOW}No common ports open")
        
        # Shodan
        print(f"\n{Fore.YELLOW}[*] Checking Shodan...")
        shodan_data = self.get_shodan_info()
        if shodan_data:
            print(f"    {Fore.GREEN}✓ Shodan data retrieved")
            if shodan_data.get('vulns'):
                print(f"    {Fore.RED}Vulnerabilities: {len(shodan_data['vulns'])}")
        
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
    parser = argparse.ArgumentParser(description='IP Address OSINT Tool')
    parser.add_argument('--ip', '-i', required=True, help='Target IP address')
    parser.add_argument('--output', '-o', help='Output file (JSON format)')
    parser.add_argument('--no-portscan', action='store_true', 
                       help='Skip port scanning')
    args = parser.parse_args()
    
    config = load_config()
    osint = IPOSINT(args.ip, config)
    
    if args.no_portscan:
        osint.check_common_ports = lambda: []
    
    results = osint.run_all_checks()
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n{Fore.GREEN}[✓] Results saved to {args.output}")


if __name__ == '__main__':
    main()
