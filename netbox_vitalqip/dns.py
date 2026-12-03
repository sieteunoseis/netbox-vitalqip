"""
DNS records from VitalQIP: turning QIP resource records into DnsRecord values, and finding the NetBox IP addresses a
record points at. No QIP or database writes here (see dns_sync.py).
"""

import ipaddress

from django.db.models import Q

# Index of the host name in QIP's data fields per type (MX: preference, host; SRV: priority, weight, port, host)
TARGET_INDEX = {"CNAME": 0, "NS": 0, "PTR": 0, "MX": 1, "SRV": 3}
ADDRESS_TYPES = ("A", "AAAA")


def normalize(name: str) -> str:
    """Lower case, no trailing dot, no surrounding spaces."""
    return (name or "").strip().rstrip(".").lower()


def qualify(name: str, zone: str) -> str:
    """
    Absolute name of a QIP owner or target: "x." stays as is, "x" becomes "x.<zone>". QIP writes the zone apex as the
    zone name and some owners already end in the zone ("ams.ohsu.edu"); those are taken as absolute too.
    """
    raw = (name or "").strip()
    zone = normalize(zone)
    if not raw or raw == "@":
        return zone
    if raw.endswith("."):
        return normalize(raw)
    value = normalize(raw)
    if value == zone or value.endswith(f".{zone}"):
        return value
    return f"{value}.{zone}"


def record_values(rr: dict, zone: str) -> dict:
    """DnsRecord field values for one QIP resource record (rr.json list entry)."""
    rr_type = str(rr.get("rrType") or "").upper()
    data = [str(rr[k]) for k in ("data1", "data2", "data3", "data4") if rr.get(k) not in (None, "")]
    target = ""
    if rr_type in ADDRESS_TYPES and data:
        target = data[0].strip()
    elif rr_type in TARGET_INDEX and len(data) > TARGET_INDEX[rr_type]:
        target = qualify(data[TARGET_INDEX[rr_type]], zone)
    ttl = rr.get("ttl")
    return {
        "zone": normalize(zone),
        "name": qualify(rr.get("owner", ""), zone),
        "rr_type": rr_type,
        "target": target,
        "data": data,
        "ttl": int(ttl) if isinstance(ttl, int) or str(ttl).lstrip("-").isdigit() else None,
        "publishing": str(rr.get("publishing") or ""),
    }


def matching_ips(record):
    """
    NetBox IP addresses `record` points at:
      * A/AAAA: the address itself
      * CNAME/MX/NS/SRV/PTR: IPs whose DNS name is the target
      * CNAME only: VIPs whose DNS name is the record's own name (the alias is published under the VIP's name), and
        for a GSLB target ("x.gslb…"), VIPs whose DNS name starts with "x." (one per site)
    """
    from ipam.models import IPAddress

    target = record.target
    if record.rr_type in ADDRESS_TYPES:
        try:
            ipaddress.ip_address(target)
        except ValueError:
            return IPAddress.objects.none()
        return IPAddress.objects.filter(address__net_host=target)
    if not target:
        return IPAddress.objects.none()
    query = Q(dns_name__iexact=target)
    if record.rr_type == "CNAME":
        vip = Q(dns_name__iexact=record.name)
        label, _, zone = target.partition(".")
        if label and zone.startswith("gslb"):
            vip |= Q(dns_name__istartswith=f"{label}.")
        query |= Q(vip, role="vip")
    return IPAddress.objects.filter(query)
