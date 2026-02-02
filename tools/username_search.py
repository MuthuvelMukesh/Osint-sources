#!/usr/bin/env python3
"""
Username Search Tool
Search for a username across multiple social media and web platforms.
"""

import argparse
import json
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List
from colorama import Fore, Style, init

init(autoreset=True)


class UsernameSearch:
    def __init__(self, username: str, config: Dict = None):
        self.username = username.strip()
        self.config = config or {}
        self.results = {
            "username": self.username,
            "platforms_found": [],
            "platforms_not_found": [],
            "total_checked": 0
        }
        
        # Platform definitions
        self.platforms = [
            {'name': 'GitHub', 'url': f'https://github.com/{username}', 'method': 'GET'},
            {'name': 'GitLab', 'url': f'https://gitlab.com/{username}', 'method': 'GET'},
            {'name': 'Twitter', 'url': f'https://twitter.com/{username}', 'method': 'GET'},
            {'name': 'Instagram', 'url': f'https://instagram.com/{username}', 'method': 'GET'},
            {'name': 'Facebook', 'url': f'https://facebook.com/{username}', 'method': 'GET'},
            {'name': 'LinkedIn', 'url': f'https://linkedin.com/in/{username}', 'method': 'GET'},
            {'name': 'Reddit', 'url': f'https://reddit.com/user/{username}', 'method': 'GET'},
            {'name': 'Medium', 'url': f'https://medium.com/@{username}', 'method': 'GET'},
            {'name': 'Pinterest', 'url': f'https://pinterest.com/{username}', 'method': 'GET'},
            {'name': 'YouTube', 'url': f'https://youtube.com/@{username}', 'method': 'GET'},
            {'name': 'TikTok', 'url': f'https://tiktok.com/@{username}', 'method': 'GET'},
            {'name': 'Twitch', 'url': f'https://twitch.tv/{username}', 'method': 'GET'},
            {'name': 'Spotify', 'url': f'https://open.spotify.com/user/{username}', 'method': 'GET'},
            {'name': 'SoundCloud', 'url': f'https://soundcloud.com/{username}', 'method': 'GET'},
            {'name': 'DeviantArt', 'url': f'https://{username}.deviantart.com', 'method': 'GET'},
            {'name': 'Behance', 'url': f'https://behance.net/{username}', 'method': 'GET'},
            {'name': 'Dribbble', 'url': f'https://dribbble.com/{username}', 'method': 'GET'},
            {'name': 'Stack Overflow', 'url': f'https://stackoverflow.com/users/{username}', 'method': 'GET'},
            {'name': 'Patreon', 'url': f'https://patreon.com/{username}', 'method': 'GET'},
            {'name': 'Telegram', 'url': f'https://t.me/{username}', 'method': 'GET'},
            {'name': 'Discord', 'url': f'https://discord.com/users/{username}', 'method': 'GET'},
            {'name': 'Steam', 'url': f'https://steamcommunity.com/id/{username}', 'method': 'GET'},
            {'name': 'Xbox Gamertag', 'url': f'https://xboxgamertag.com/search/{username}', 'method': 'GET'},
            {'name': 'Bitbucket', 'url': f'https://bitbucket.org/{username}', 'method': 'GET'},
            {'name': 'Keybase', 'url': f'https://keybase.io/{username}', 'method': 'GET'},
        ]

    def check_platform(self, platform: Dict) -> Dict:
        """Check if username exists on a platform"""
        try:
            headers = {
                'User-Agent': self.config.get('settings', {}).get('user_agent', 
                    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')
            }
            
            response = requests.get(
                platform['url'],
                headers=headers,
                timeout=10,
                allow_redirects=True
            )
            
            # Consider 200-299 as found
            if 200 <= response.status_code < 300:
                return {
                    'name': platform['name'],
                    'url': platform['url'],
                    'status': 'found',
                    'status_code': response.status_code
                }
            else:
                return {
                    'name': platform['name'],
                    'url': platform['url'],
                    'status': 'not_found',
                    'status_code': response.status_code
                }
        except requests.exceptions.Timeout:
            return {'name': platform['name'], 'status': 'timeout'}
        except requests.exceptions.RequestException as e:
            return {'name': platform['name'], 'status': 'error', 'error': str(e)}

    def search_all_platforms(self, max_workers: int = 10):
        """Search username across all platforms concurrently"""
        print(f"{Fore.CYAN}[*] Searching for username: {self.username}")
        print(f"{Fore.CYAN}[*] Checking {len(self.platforms)} platforms...")
        print(f"{Fore.CYAN}{'='*60}")
        
        found = []
        not_found = []
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_platform = {
                executor.submit(self.check_platform, platform): platform 
                for platform in self.platforms
            }
            
            for future in as_completed(future_to_platform):
                result = future.result()
                
                if result['status'] == 'found':
                    found.append(result)
                    print(f"{Fore.GREEN}[✓] {result['name']}: {result['url']}")
                elif result['status'] == 'not_found':
                    not_found.append(result)
                    print(f"{Fore.RED}[✗] {result['name']}")
                else:
                    print(f"{Fore.YELLOW}[?] {result['name']}: {result['status']}")
        
        self.results["platforms_found"] = found
        self.results["platforms_not_found"] = not_found
        self.results["total_checked"] = len(self.platforms)
        
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.GREEN}[+] Found on {len(found)} platforms")
        print(f"{Fore.RED}[-] Not found on {len(not_found)} platforms")
        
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
    parser = argparse.ArgumentParser(description='Username Search Tool')
    parser.add_argument('--username', '-u', required=True, help='Target username')
    parser.add_argument('--output', '-o', help='Output file (JSON format)')
    parser.add_argument('--workers', '-w', type=int, default=10, 
                       help='Number of concurrent workers (default: 10)')
    args = parser.parse_args()
    
    config = load_config()
    searcher = UsernameSearch(args.username, config)
    results = searcher.search_all_platforms(max_workers=args.workers)
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n{Fore.GREEN}[✓] Results saved to {args.output}")


if __name__ == '__main__':
    main()
