
import ipaddress
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"
API_TIMEOUT_SECONDS = 5


def get_ip_classification(address: str) -> dict:
    """Identify the basic category of an IP address."""

    ip = ipaddress.ip_address(address)

    if ip.is_loopback:
        category = "LOOPBACK"
    elif ip.is_private:
        category = "PRIVATE"
    elif ip.is_multicast:
        category = "MULTICAST"
    elif ip.is_reserved:
        category = "RESERVED"
    elif ip.is_global:
        category = "PUBLIC"
    else:
        category = "OTHER"

    return {
        "address": str(ip),
        "version": ip.version,
        "category": category,
        "is_global": ip.is_global,
    }


def check_abuseipdb_reputation(address: str) -> dict:
    """
    Check the reputation of a public IP using AbuseIPDB.

    The API key must be supplied through the
    ABUSEIPDB_API_KEY environment variable.
    """

    ip = ipaddress.ip_address(address)

    if not ip.is_global:
        return {
            "status": "not_applicable",
            "message": (
                "External reputation lookup is only performed "
                "for globally routable public IP addresses."
            ),
            "provider": "AbuseIPDB",
            "abuse_confidence_score": None,
            "total_reports": None,
            "last_reported_at": None,
        }

    api_key = os.getenv("ABUSEIPDB_API_KEY")

    if not api_key:
        return {
            "status": "not_configured",
            "message": (
                "AbuseIPDB API key is not configured. "
                "External reputation lookup was skipped."
            ),
            "provider": "AbuseIPDB",
            "abuse_confidence_score": None,
            "total_reports": None,
            "last_reported_at": None,
        }

    parameters = urlencode({
        "ipAddress": str(ip),
        "maxAgeInDays": 90,
    })

    request = Request(
        f"{ABUSEIPDB_API_URL}?{parameters}",
        headers={
            "Key": api_key,
            "Accept": "application/json",
        },
        method="GET",
    )

    try:
        with urlopen(
            request,
            timeout=API_TIMEOUT_SECONDS,
        ) as response:
            result = json.loads(
                response.read().decode("utf-8")
            )

        data = result.get("data", {})

        return {
            "status": "completed",
            "provider": "AbuseIPDB",
            "ip_address": data.get("ipAddress"),
            "abuse_confidence_score": data.get(
                "abuseConfidenceScore"
            ),
            "total_reports": data.get("totalReports"),
            "last_reported_at": data.get("lastReportedAt"),
            "country_code": data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "is_whitelisted": data.get("isWhitelisted"),
            "message": (
                "Reputation information retrieved. "
                "A reputation score is an indicator and "
                "must be reviewed in context."
            ),
        }

    except HTTPError as error:
        if error.code == 429:
            message = "AbuseIPDB rate limit reached."
        elif error.code in (401, 403):
            message = (
                "AbuseIPDB rejected the API credentials "
                "or the request is not authorized."
            )
        else:
            message = (
                f"AbuseIPDB returned HTTP status {error.code}."
            )

        return {
            "status": "provider_error",
            "provider": "AbuseIPDB",
            "message": message,
            "abuse_confidence_score": None,
            "total_reports": None,
            "last_reported_at": None,
        }

    except (URLError, TimeoutError):
        return {
            "status": "unavailable",
            "provider": "AbuseIPDB",
            "message": (
                "Unable to reach AbuseIPDB. "
                "Check the network connection and try again."
            ),
            "abuse_confidence_score": None,
            "total_reports": None,
            "last_reported_at": None,
        }

    except (ValueError, KeyError, TypeError):
        return {
            "status": "invalid_response",
            "provider": "AbuseIPDB",
            "message": (
                "The reputation provider returned "
                "an unexpected response."
            ),
            "abuse_confidence_score": None,
            "total_reports": None,
            "last_reported_at": None,
        }


def enrich_ip_address(address: str) -> dict:
    """Combine IP classification and external reputation."""

    classification = get_ip_classification(address)

    reputation = check_abuseipdb_reputation(address)

    return {
        "classification": classification,
        "reputation": reputation,
    }
