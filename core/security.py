from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from .exceptions import ValidationError


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]{1,128}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
HASH_RE = re.compile(r"^[A-Fa-f0-9]{32}$|^[A-Fa-f0-9]{40}$|^[A-Fa-f0-9]{64}$")


def normalize_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if "://" in domain:
        domain = urlparse(domain).hostname or ""
    if not DOMAIN_RE.match(domain):
        raise ValidationError("Invalid domain")
    return domain


def normalize_email(value: str) -> str:
    email = value.strip().lower()
    if not EMAIL_RE.match(email):
        raise ValidationError("Invalid email address")
    return email


def normalize_username(value: str) -> str:
    username = value.strip()
    if not USERNAME_RE.match(username):
        raise ValidationError("Invalid username")
    return username


def normalize_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError("Invalid IP address") from exc
    return str(ip)


def normalize_hash(value: str) -> str:
    digest = value.strip()
    if not HASH_RE.match(digest):
        raise ValidationError("Invalid hash")
    return digest.lower()


def _validate_single_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    # Check IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped

    str_ip = str(ip)
    if str_ip in {"169.254.169.254", "metadata.google.internal"}:
        raise ValidationError("Cloud metadata services are not allowed")

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValidationError(f"Internal/non-public network IP addresses are not allowed ({str_ip})")


# CRITICAL SECURITY: Future implementers must call resolve_and_validate before
# making any outbound HTTP requests. Do NOT bypass this helper.
def resolve_and_validate(url_or_host: str) -> list[str]:
    """
    Resolve a hostname or URL and validate that all resolved IP addresses are public.
    Rejects private, loopback, link-local, multicast, cloud metadata (169.254.169.254),
    and reserved IP ranges.
    Raises ValidationError if resolution fails or any IP is non-public.
    """
    raw = url_or_host.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/")[0].split(":")[0]

    if not host:
        raise ValidationError("Invalid or empty host for validation")

    # If it is already an IP address
    try:
        ip = ipaddress.ip_address(host)
        _validate_single_ip(ip)
        return [str(ip)]
    except ValueError:
        pass

    # Resolve hostname via socket.getaddrinfo
    try:
        addr_info = socket.getaddrinfo(host, None)
    except (socket.gaierror, socket.herror, OSError) as exc:
        raise ValidationError(f"Hostname resolution failed for {host}") from exc

    if not addr_info:
        raise ValidationError(f"No address records found for {host}")

    resolved_ips: list[str] = []
    for item in addr_info:
        sockaddr = item[4]
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValidationError(f"Invalid IP address resolved: {ip_str}") from exc

        _validate_single_ip(ip)
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValidationError(f"No public addresses resolved for {host}")

    return resolved_ips


def validate_public_url(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValidationError("URL must be http(s)")
    resolve_and_validate(value)
    return value.strip()


def classify_indicator(value: str) -> str:
    raw = value.strip()
    if EMAIL_RE.match(raw):
        return "EMAIL"
    try:
        normalize_ip(raw)
        return "IP"
    except ValidationError:
        pass
    if raw.startswith(("http://", "https://")):
        return "URL"
    if HASH_RE.match(raw):
        return "HASH"
    if " " not in raw:
        try:
            normalize_domain(raw)
            return "DOMAIN"
        except ValidationError:
            if USERNAME_RE.match(raw):
                return "USERNAME"
    if raw.startswith("+") or raw.replace("-", "").replace(" ", "").isdigit():
        return "PHONE"
    return "ORGANIZATION"

