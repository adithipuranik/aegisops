
from ipaddress import ip_address

from fastapi import APIRouter, HTTPException

from app.services.ip_threat_intelligence import enrich_ip_address


router = APIRouter()


@router.get("/{ip_address}")
def get_ip_intelligence(ip_address: str):
    """
    Retrieve IP classification and external reputation
    information for an IP address.
    """

    try:
        validated_ip = str(ip_address_fn(ip_address))

        return {
            "message": "IP intelligence lookup completed.",
            "ip_intelligence": enrich_ip_address(validated_ip),
        }

    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="Invalid IP address.",
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve IP intelligence.",
        )


def ip_address_fn(address: str):
    """Validate an IPv4 or IPv6 address."""
    return ip_address(address)
