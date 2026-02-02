#!/usr/bin/env python3
"""
Social Media OSINT Tool
Gather intelligence from social media platforms.
"""

import argparse
import json
import requests
from typing import Dict, List
from colorama import Fore, Style, init

init(autoreset=True)


class SocialOSINT:
    def __init__(self, username: str, config: Dict = None):
        self.username = username.strip()
        self.config = config or {}
        self.results = {
            "username": self.username,
            "profiles": {}
        }

    def check_github(self) -> Dict:
        """Get GitHub profile information"""
        try:
            url = f'https://api.github.com/users/{self.username}'
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    "exists": True,
                    "name": data.get('name'),
                    "bio": data.get('bio'),
                    "location": data.get('location'),
                    "email": data.get('email'),
                    "public_repos": data.get('public_repos'),
                    "followers": data.get('followers'),
                    "following": data.get('following'),
                    "created_at": data.get('created_at'),
                    "url": data.get('html_url')
                }
            else:
                return {"exists": False}
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not check GitHub - {e}")
            return {"exists": False, "error": str(e)}

    def check_twitter(self) -> Dict:
        """Check if Twitter/X profile exists"""
        try:
            url = f'https://twitter.com/{self.username}'
            headers = {
                'User-Agent': self.config.get('settings', {}).get('user_agent', 
                    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')
            }
            response = requests.head(url, headers=headers, timeout=10, allow_redirects=True)
            
            if response.status_code == 200:
                return {
                    "exists": True,
                    "url": url
                }
            else:
                return {"exists": False}
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not check Twitter - {e}")
            return {"exists": False, "error": str(e)}

    def check_instagram(self) -> Dict:
        """Check if Instagram profile exists"""
        try:
            url = f'https://www.instagram.com/{self.username}/'
            headers = {
                'User-Agent': self.config.get('settings', {}).get('user_agent', 
                    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')
            }
            response = requests.head(url, headers=headers, timeout=10, allow_redirects=True)
            
            if response.status_code == 200:
                return {
                    "exists": True,
                    "url": url
                }
            else:
                return {"exists": False}
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not check Instagram - {e}")
            return {"exists": False, "error": str(e)}

    def check_reddit(self) -> Dict:
        """Get Reddit user information"""
        try:
            url = f'https://www.reddit.com/user/{self.username}/about.json'
            headers = {
                'User-Agent': self.config.get('settings', {}).get('user_agent', 
                    'OSINT-Toolkit/1.0')
            }
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()['data']
                return {
                    "exists": True,
                    "karma": data.get('total_karma'),
                    "created_utc": data.get('created_utc'),
                    "is_gold": data.get('is_gold'),
                    "url": f"https://reddit.com/user/{self.username}"
                }
            else:
                return {"exists": False}
        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not check Reddit - {e}")
            return {"exists": False, "error": str(e)}

    def run_all_checks(self):
        """Run all social media checks"""
        print(f"{Fore.CYAN}[*] Running Social Media OSINT for: {self.username}")
        print(f"{Fore.CYAN}{'='*60}")
        
        # GitHub
        print(f"{Fore.YELLOW}[*] Checking GitHub...")
        github = self.check_github()
        self.results["profiles"]["github"] = github
        if github.get("exists"):
            print(f"    {Fore.GREEN}✓ Profile found: {github.get('url')}")
            if github.get('name'):
                print(f"      Name: {github['name']}")
            if github.get('location'):
                print(f"      Location: {github['location']}")
            print(f"      Repos: {github.get('public_repos', 0)} | "
                  f"Followers: {github.get('followers', 0)}")
        else:
            print(f"    {Fore.RED}✗ Profile not found")
        
        # Twitter
        print(f"\n{Fore.YELLOW}[*] Checking Twitter/X...")
        twitter = self.check_twitter()
        self.results["profiles"]["twitter"] = twitter
        if twitter.get("exists"):
            print(f"    {Fore.GREEN}✓ Profile found: {twitter.get('url')}")
        else:
            print(f"    {Fore.RED}✗ Profile not found")
        
        # Instagram
        print(f"\n{Fore.YELLOW}[*] Checking Instagram...")
        instagram = self.check_instagram()
        self.results["profiles"]["instagram"] = instagram
        if instagram.get("exists"):
            print(f"    {Fore.GREEN}✓ Profile found: {instagram.get('url')}")
        else:
            print(f"    {Fore.RED}✗ Profile not found")
        
        # Reddit
        print(f"\n{Fore.YELLOW}[*] Checking Reddit...")
        reddit = self.check_reddit()
        self.results["profiles"]["reddit"] = reddit
        if reddit.get("exists"):
            print(f"    {Fore.GREEN}✓ Profile found: {reddit.get('url')}")
            print(f"      Karma: {reddit.get('karma', 0)}")
        else:
            print(f"    {Fore.RED}✗ Profile not found")
        
        print(f"{Fore.CYAN}{'='*60}")
        
        # Summary
        found_count = sum(1 for p in self.results["profiles"].values() if p.get("exists"))
        print(f"{Fore.GREEN}[+] Found {found_count} social media profiles")
        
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
    parser = argparse.ArgumentParser(description='Social Media OSINT Tool')
    parser.add_argument('--username', '-u', required=True, help='Target username')
    parser.add_argument('--output', '-o', help='Output file (JSON format)')
    args = parser.parse_args()
    
    config = load_config()
    osint = SocialOSINT(args.username, config)
    results = osint.run_all_checks()
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n{Fore.GREEN}[✓] Results saved to {args.output}")


if __name__ == '__main__':
    main()
