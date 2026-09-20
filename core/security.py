from __future__ import annotations

import ipaddress
import re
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


def validate_public_url(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValidationError("URL must be http(s)")
    host = parsed.hostname
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            raise ValidationError("Internal network URLs are not allowed")
    except ValueError:
        pass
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

