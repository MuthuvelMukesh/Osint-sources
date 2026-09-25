import asyncio
import hashlib
import os
import tempfile
from fastapi import APIRouter, HTTPException, UploadFile, File

from core.config import load_legacy_config, settings
from core.exceptions import ActiveReconDisabled, ValidationError
from core.security import normalize_domain, normalize_email, normalize_ip, normalize_username, validate_public_url
from correlation.confidence import confidence_from_sources
from correlation.entity_resolver import entities_from_scan
from correlation.relationship_engine import relate_entities
from database import repositories
from integrations.crtsh import lookup_crtsh
from integrations.feodotracker import lookup_feodotracker
from integrations.malwarebazaar import lookup_malwarebazaar
from integrations.threatfox import lookup_threatfox
from integrations.urlhaus import lookup_urlhaus
from tools.domain_osint import DomainOSINT
from tools.email_osint import EmailOSINT
from tools.ip_osint import IPOSINT
from tools.metadata_extractor import MetadataExtractor
from tools.social_osint import SocialOSINT
from tools.username_search import UsernameSearch

from .common import envelope, raise_http
from .schemas import DomainRequest, EmailRequest, IPRequest, IndicatorRequest, UsernameRequest


router = APIRouter(prefix="/api/v1", tags=["osint"])
config = load_legacy_config()


def _store_scan(scan_type: str, target: str, source: str, result: dict, confidence: str = "LOW", url: str | None = None) -> dict:
    evidence = repositories.add_evidence(
        source=source,
        collector=f"{scan_type}_collector",
        raw_result=result,
        normalized_result={"target": target, "type": scan_type, "result": result},
        confidence=confidence,
        url=url,
    )
    entities = entities_from_scan(target, scan_type, result, source)
    if len(entities) > 1:
        for related in entities[1:]:
            relate_entities(entities[0], related, f"observed_{scan_type}_association", "LOW", [evidence["id"]])
    return evidence


@router.post("/email")
async def scan_email(request: EmailRequest) -> dict:
    try:
        email = normalize_email(request.email)
        osint = EmailOSINT(email, config)
        osint.validate_format()
        if osint.results["valid_format"]:
            osint.check_domain()
            osint.check_disposable()
            osint.check_haveibeenpwned()
            osint.search_social_profiles()
        evidence = _store_scan("email", email, "EmailOSINT", osint.results, "MEDIUM")
        return envelope(osint.results, [evidence])
    except Exception as exc:
        raise_http(exc)


@router.post("/domain")
async def scan_domain(request: DomainRequest) -> dict:
    try:
        domain = normalize_domain(request.domain)
        if request.active and not settings.active_recon_enabled:
            raise ActiveReconDisabled("Active domain reconnaissance is disabled by default")
        osint = DomainOSINT(domain, config)
        osint.get_whois()
        osint.get_dns_records()
        if request.active:
            osint.enumerate_subdomains()
            osint.results["mode"] = "ACTIVE"
        else:
            crt_res = await lookup_crtsh(domain)
            if crt_res.status == "success":
                osint.results["subdomains"] = crt_res.data.get("subdomains", [])
            else:
                osint.results["subdomains"] = []
            osint.results["mode"] = "PASSIVE"
        osint.detect_web_technologies()
        evidence = _store_scan("domain", domain, "DomainOSINT", osint.results, "MEDIUM")
        return envelope(osint.results, [evidence])
    except Exception as exc:
        raise_http(exc)


@router.post("/username")
async def search_username(request: UsernameRequest) -> dict:
    try:
        username = normalize_username(request.username)
        searcher = UsernameSearch(username, config)
        found = []
        not_found = []
        errors = []
        for platform in searcher.platforms[:15]:
            result = searcher.check_platform(platform)
            result["source"] = "UsernameSearch"
            result["confidence"] = "medium" if result.get("status") == "found" else "low"
            if result["status"] == "found":
                found.append(result)
            elif result["status"] == "not_found":
                not_found.append(result)
            else:
                errors.append(result)
        searcher.results["platforms_found"] = found
        searcher.results["platforms_not_found"] = not_found
        searcher.results["errors"] = errors
        searcher.results["total_checked"] = len(found) + len(not_found) + len(errors)
        evidence = _store_scan("username", username, "UsernameSearch", searcher.results, "LOW")
        return envelope(searcher.results, [evidence], errors=[{"provider": item.get("name"), "status": item.get("status")} for item in errors])
    except Exception as exc:
        raise_http(exc)


@router.post("/ip")
async def scan_ip(request: IPRequest) -> dict:
    try:
        ip = normalize_ip(request.ip)
        if not request.skip_portscan and not settings.active_recon_enabled:
            raise ActiveReconDisabled("Active port scanning is disabled by default")
        osint = IPOSINT(ip, config)
        osint.get_geolocation()
        osint.get_reverse_dns()
        if not request.skip_portscan:
            osint.check_common_ports()
        osint.results["mode"] = "PASSIVE" if request.skip_portscan else "ACTIVE"
        evidence = _store_scan("ip", ip, "IPOSINT", osint.results, "MEDIUM")
        return envelope(osint.results, [evidence])
    except Exception as exc:
        raise_http(exc)


@router.post("/social")
async def scan_social(request: UsernameRequest) -> dict:
    try:
        username = normalize_username(request.username)
        osint = SocialOSINT(username, config)
        osint.results["profiles"]["github"] = osint.check_github()
        osint.results["profiles"]["twitter"] = osint.check_twitter()
        osint.results["profiles"]["instagram"] = osint.check_instagram()
        osint.results["profiles"]["reddit"] = osint.check_reddit()
        evidence = _store_scan("username", username, "SocialOSINT", osint.results, "LOW")
        return envelope(osint.results, [evidence])
    except Exception as exc:
        raise_http(exc)


@router.post("/threat")
async def threat_lookup(request: IndicatorRequest) -> dict:
    indicator = request.value.strip()

    # Query all keyless collectors concurrently
    collector_results = await asyncio.gather(
        lookup_urlhaus(indicator),
        lookup_threatfox(indicator),
        lookup_malwarebazaar(indicator),
        lookup_feodotracker(indicator),
        return_exceptions=True,
    )

    sources = []
    errors = []
    matching_sources_count = 0

    for item in collector_results:
        if isinstance(item, Exception):
            errors.append({"error": str(item)})
            continue
        source_entry = {
            "name": item.provider,
            "status": item.status,
            "match_count": item.data.get("match_count", 0),
            "matches": item.data.get("matches", []),
            "observed_at": item.observed_at,
        }
        if item.error:
            source_entry["error"] = item.error
            errors.append({"provider": item.provider, "error": item.error})

        if item.status == "success" and item.data.get("match_count", 0) > 0:
            matching_sources_count += 1

        sources.append(source_entry)

    if matching_sources_count > 0:
        confidence = confidence_from_sources(matching_sources_count)
        overall = f"THREAT_DETECTED_{confidence}"
    else:
        confidence = "UNVERIFIED"
        overall = "NO_MATCHES_FOUND"

    result = {
        "indicator": indicator,
        "overall": overall,
        "confidence": confidence,
        "matching_sources_count": matching_sources_count,
        "sources": sources,
    }

    evidence = _store_scan("threat_indicator", indicator, "ThreatIntel", result, confidence)
    return envelope(result, [evidence], errors=errors)


@router.post("/url")
async def url_lookup(request: IndicatorRequest) -> dict:
    try:
        url = validate_public_url(request.value)
        result = {
            "url": url,
            "mode": "PASSIVE",
            "validated": True,
            "ssrf_protection": "internal network targets blocked",
            "note": "URL fetching is staged behind validation; no active content retrieval is performed here.",
        }
        evidence = _store_scan("url", url, "URLValidator", result, "LOW")
        return envelope(result, [evidence])
    except Exception as exc:
        raise_http(exc)


@router.post("/file")
async def analyze_file(file: UploadFile = File(...)) -> dict:
    suffix = os.path.splitext(file.filename or "upload.bin")[1]
    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds 10 MB limit")
    digest = {
        "md5": hashlib.md5(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as handle:
        handle.write(content)
        temp_path = handle.name
    try:
        extractor = MetadataExtractor(temp_path)
        result = extractor.extract()
        result["filename"] = file.filename
        result["hashes"] = digest
        result["mime_type"] = file.content_type
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
    evidence = _store_scan("file", digest["sha256"], "MetadataExtractor", result, "MEDIUM")
    return envelope(result, [evidence])


@router.post("/dorks")
async def dork_assistant(request: IndicatorRequest) -> dict:
    domain = normalize_domain(request.value)
    queries = [
        f"site:{domain}",
        f"site:{domain} filetype:pdf",
        f"site:{domain} filetype:doc",
        f"site:{domain} filetype:xls",
        f'site:github.com "{domain}"',
        f'"{domain}"',
    ]
    result = {"target": domain, "queries": queries, "note": "Generated only; search-engine controls are not bypassed."}
    evidence = _store_scan("domain", domain, "DorkAssistant", result, "LOW")
    return envelope(result, [evidence])


@router.post("/phone")
async def phone_lookup(request: UsernameRequest) -> dict:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone

    try:
        parsed = phonenumbers.parse(request.username, None)
        result = {
            "input": request.username,
            "valid": phonenumbers.is_valid_number(parsed),
            "possible": phonenumbers.is_possible_number(parsed),
            "country_region": geocoder.description_for_number(parsed, "en"),
            "carrier": carrier.name_for_number(parsed, "en"),
            "timezones": list(timezone.time_zones_for_number(parsed)),
            "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "note": "Subscriber identity is not inferred.",
        }
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    evidence = _store_scan("phone", result["e164"], "phonenumbers", result, "MEDIUM")
    return envelope(result, [evidence])
