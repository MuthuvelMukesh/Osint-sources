from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from .base import SourceDefinition


LAST_VERIFIED = "2026-09-20"


SOURCES: list[SourceDefinition] = [
    SourceDefinition("DNS Resolver", "domain", "public_data", False, False, "active", "DNS public records", "resolver dependent", LAST_VERIFIED, notes="Used for MX, A, AAAA, NS, TXT, SOA, CAA, PTR where supported."),
    SourceDefinition("WHOIS", "domain", "public_data", False, False, "active", "Registry terms vary", "registry dependent", LAST_VERIFIED),
    SourceDefinition("RDAP", "domain_ip", "public_data", False, False, "planned", "Registry terms vary", "registry dependent", LAST_VERIFIED),
    SourceDefinition("crt.sh", "domain", "public_data", False, False, "planned", "crt.sh public certificate transparency data", "best effort", LAST_VERIFIED, "https://crt.sh"),
    SourceDefinition("Wayback Machine", "archive", "public_data", False, False, "planned", "Internet Archive terms", "polite use", LAST_VERIFIED, "https://web.archive.org"),
    SourceDefinition("Common Crawl", "archive", "public_data", False, False, "planned", "Common Crawl terms", "polite use", LAST_VERIFIED, "https://commoncrawl.org"),
    SourceDefinition("GitHub Public API", "social", "free_api", False, False, "active", "GitHub API terms", "unauthenticated rate limited", LAST_VERIFIED, "https://api.github.com"),
    SourceDefinition("Reddit Public Profile", "social", "public_data", False, False, "active", "Reddit terms", "best effort", LAST_VERIFIED),
    SourceDefinition("ip-api.com", "ip", "free_api", False, False, "active", "ip-api free non-commercial terms", "45 requests/minute", LAST_VERIFIED, "http://ip-api.com", "HTTP-only free endpoint; replaceable provider."),
    SourceDefinition("URLhaus", "threat_intelligence", "free_community_feed", False, False, "planned", "abuse.ch terms", "polite use", LAST_VERIFIED, "https://urlhaus.abuse.ch"),
    SourceDefinition("ThreatFox", "threat_intelligence", "free_community_feed", False, False, "planned", "abuse.ch terms", "polite use", LAST_VERIFIED, "https://threatfox.abuse.ch"),
    SourceDefinition("MalwareBazaar", "threat_intelligence", "free_community_feed", False, False, "planned", "abuse.ch terms", "polite use", LAST_VERIFIED, "https://bazaar.abuse.ch"),
    SourceDefinition("Feodo Tracker", "threat_intelligence", "free_community_feed", False, False, "planned", "abuse.ch terms", "polite use", LAST_VERIFIED, "https://feodotracker.abuse.ch"),
    SourceDefinition("AlienVault OTX", "threat_intelligence", "free_api", True, False, "optional", "OTX terms", "API dependent", LAST_VERIFIED, "https://otx.alienvault.com", "Optional API key; not required for startup."),
    SourceDefinition("USGS Earthquake Feed", "events", "public_data", False, False, "planned", "USGS public data", "polite use", LAST_VERIFIED, "https://earthquake.usgs.gov"),
    SourceDefinition("GDELT", "news", "public_data", False, False, "planned", "GDELT terms", "polite use", LAST_VERIFIED, "https://www.gdeltproject.org"),
    SourceDefinition("ReliefWeb", "events", "free_api", False, False, "planned", "ReliefWeb API terms", "polite use", LAST_VERIFIED, "https://reliefweb.int"),
    SourceDefinition("OpenStreetMap", "geoint", "open_source", False, False, "planned", "ODbL", "tile/provider dependent", LAST_VERIFIED, "https://www.openstreetmap.org"),
    SourceDefinition("Leaflet", "frontend_map", "open_source", False, False, "active", "BSD-2-Clause", "local library/CDN", LAST_VERIFIED, "https://leafletjs.com"),
    SourceDefinition("Cytoscape.js", "frontend_graph", "open_source", False, False, "active", "MIT", "local library/CDN", LAST_VERIFIED, "https://js.cytoscape.org"),
    SourceDefinition("Sherlock", "username", "local_tool", False, False, "optional", "MIT", "local execution", LAST_VERIFIED, "https://github.com/sherlock-project/sherlock", "Optional if installed locally."),
    SourceDefinition("Maigret", "username", "local_tool", False, False, "optional", "MIT", "local execution", LAST_VERIFIED, "https://github.com/soxoj/maigret", "Optional if installed locally."),
    SourceDefinition("WhatsMyName", "username", "open_source", False, False, "planned", "Creative Commons/source license", "local dataset", LAST_VERIFIED),
    SourceDefinition("Holehe", "email", "local_tool", False, False, "optional", "GPL-3.0", "local execution", LAST_VERIFIED, "https://github.com/megadose/holehe", "Optional if installed locally."),
    SourceDefinition("Shodan", "ip", "optional_api", True, False, "optional", "Shodan terms", "API dependent", LAST_VERIFIED, "https://www.shodan.io", "Freemium/optional only; never core."),
    SourceDefinition("VirusTotal", "threat_intelligence", "optional_api", True, False, "optional", "VirusTotal terms", "API dependent", LAST_VERIFIED, "https://www.virustotal.com", "Optional only; never core."),
    SourceDefinition("AbuseIPDB", "threat_intelligence", "optional_api", True, False, "optional", "AbuseIPDB terms", "API dependent", LAST_VERIFIED, "https://www.abuseipdb.com", "Optional only; never core."),
]


_disabled: set[str] = set()


def list_sources(category: str | None = None) -> list[dict]:
    sources: Iterable[SourceDefinition] = SOURCES
    if category:
        sources = (source for source in sources if source.category == category)
    output = []
    for source in sources:
        item = source.as_dict()
        item["enabled"] = source.name not in _disabled and source.enabled
        output.append(item)
    return output


def set_source_enabled(name: str, enabled: bool) -> dict:
    known = {source.name for source in SOURCES}
    if name not in known:
        raise KeyError(name)
    if enabled:
        _disabled.discard(name)
    else:
        _disabled.add(name)
    return {"name": name, "enabled": enabled, "updated_at": datetime.now(timezone.utc).isoformat()}


def source_health() -> list[dict]:
    now = datetime.now(timezone.utc).isoformat()
    return [
        {
            "source": source["name"],
            "status": "disabled" if not source["enabled"] else ("online" if source["status"] == "active" else source["status"]),
            "response_time_ms": None,
            "failure_count": 0,
            "last_successful_query": now if source["status"] == "active" else None,
            "rate_limit_status": source["rate_limit"],
        }
        for source in list_sources()
    ]

