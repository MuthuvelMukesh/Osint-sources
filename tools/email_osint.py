#!/usr/bin/env python3
"""
Email OSINT Tool
Gather intelligence about email addresses including validation, breach checks, and more.
"""

import argparse
import json
import re
import requests
from typing import Dict, List
import sys
import dns.resolver
from colorama import Fore, Style, init

init(autoreset=True)


class EmailOSINT:
    def __init__(self, email: str, config: Dict = None):
        self.email = email.lower().strip()
        self.config = config or {}
        self.results = {
            "email": self.email,
            "valid_format": False,
            "domain_exists": False,
            "mx_records": [],
            "disposable": False,
            "breaches": [],
            "social_profiles": []
        }

    def validate_format(self) -> bool:
        """Validate email format using regex"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        self.results["valid_format"] = bool(re.match(pattern, self.email))
        return self.results["valid_format"]

    def check_domain(self) -> bool:
        """Check if domain has MX records"""
        try:
            domain = self.email.split('@')[1]
            mx_records = dns.resolver.resolve(domain, 'MX')
            self.results["domain_exists"] = True
            self.results["mx_records"] = [str(r.exchange) for r in mx_records]
            return True
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, IndexError):
            self.results["domain_exists"] = False
            return False
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not check domain - {e}")
            return False

    def check_disposable(self) -> bool:
        """Check if email is from a disposable email service"""
        disposable_domains = [
            'tempmail.com', 'guerrillamail.com', '10minutemail.com',
            'mailinator.com', 'throwaway.email', 'temp-mail.org',
            'trashmail.com', 'yopmail.com', 'getnada.com'
        ]
        domain = self.email.split('@')[1] if '@' in self.email else ''
        self.results["disposable"] = domain in disposable_domains
        return self.results["disposable"]

    def check_haveibeenpwned(self) -> List[str]:
        """Check if email appears in known data breaches (requires API key)"""
        api_key = self.config.get('api_keys', {}).get('haveibeenpwned', '')
        if not api_key or api_key == 'YOUR_HIBP_API_KEY':
            print(f"{Fore.YELLOW}Info: HIBP API key not configured, skipping breach check")
            return []

        try:
            headers = {
                'hibp-api-key': api_key,
                'user-agent': 'OSINT-Toolkit'
            }
            url = f'https://haveibeenpwned.com/api/v3/breachedaccount/{self.email}'
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                breaches = response.json()
                self.results["breaches"] = [breach['Name'] for breach in breaches]
            elif response.status_code == 404:
                self.results["breaches"] = []
            else:
                print(f"{Fore.YELLOW}Warning: HIBP returned status {response.status_code}")
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not check breaches - {e}")
        
        return self.results["breaches"]

    def search_social_profiles(self) -> List[Dict]:
        """Search for associated social media profiles"""
        username = self.email.split('@')[0]
        platforms = [
            {'name': 'GitHub', 'url': f'https://github.com/{username}'},
            {'name': 'Twitter', 'url': f'https://twitter.com/{username}'},
            {'name': 'LinkedIn', 'url': f'https://linkedin.com/in/{username}'},
            {'name': 'Instagram', 'url': f'https://instagram.com/{username}'},
        ]
        
        found_profiles = []
        for platform in platforms:
            try:
                response = requests.head(
                    platform['url'],
                    timeout=5,
                    allow_redirects=True,
                    headers={'User-Agent': self.config.get('settings', {}).get('user_agent', 'Mozilla/5.0')}
                )
                if response.status_code == 200:
                    found_profiles.append(platform)
            except:
                pass
        
        self.results["social_profiles"] = found_profiles
        return found_profiles

    def run_all_checks(self):
        """Run all OSINT checks"""
        print(f"{Fore.CYAN}[*] Running Email OSINT for: {self.email}")
        print(f"{Fore.CYAN}{'='*60}")
        
        # Format validation
        print(f"{Fore.YELLOW}[*] Validating email format...")
        valid = self.validate_format()
        status = f"{Fore.GREEN}✓ Valid" if valid else f"{Fore.RED}✗ Invalid"
        print(f"    {status}")
        
        if not valid:
            print(f"{Fore.RED}[!] Invalid email format. Stopping checks.")
            return self.results
        
        # Domain check
        print(f"{Fore.YELLOW}[*] Checking domain...")
        domain_exists = self.check_domain()
        if domain_exists:
            print(f"    {Fore.GREEN}✓ Domain exists")
            print(f"    MX Records: {', '.join(self.results['mx_records'][:3])}")
        else:
            print(f"    {Fore.RED}✗ Domain not found or no MX records")
        
        # Disposable check
        print(f"{Fore.YELLOW}[*] Checking if disposable...")
        disposable = self.check_disposable()
        status = f"{Fore.RED}✗ Disposable email" if disposable else f"{Fore.GREEN}✓ Not disposable"
        print(f"    {status}")
        
        # Breach check
        print(f"{Fore.YELLOW}[*] Checking data breaches...")
        breaches = self.check_haveibeenpwned()
        if breaches:
            print(f"    {Fore.RED}✗ Found in {len(breaches)} breaches:")
            for breach in breaches[:5]:
                print(f"      - {breach}")
        else:
            print(f"    {Fore.GREEN}✓ No known breaches")
        
        # Social profiles
        print(f"{Fore.YELLOW}[*] Searching social media profiles...")
        profiles = self.search_social_profiles()
        if profiles:
            print(f"    {Fore.GREEN}✓ Found {len(profiles)} potential profiles:")
            for profile in profiles:
                print(f"      - {profile['name']}: {profile['url']}")
        else:
            print(f"    {Fore.YELLOW}No profiles found")
        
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
    parser = argparse.ArgumentParser(description='Email OSINT Tool')
    parser.add_argument('--email', '-e', required=True, help='Target email address')
    parser.add_argument('--output', '-o', help='Output file (JSON format)')
    args = parser.parse_args()
    
    config = load_config()
    osint = EmailOSINT(args.email, config)
    results = osint.run_all_checks()
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n{Fore.GREEN}[✓] Results saved to {args.output}")


if __name__ == '__main__':
    main()
