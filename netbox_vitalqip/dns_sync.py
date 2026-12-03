"""
Sync DNS records from VitalQIP into DnsRecord: every record of each configured zone (`dns_zones`) is created, updated or
deleted to match QIP, keyed on QIP's record ID. QIP is only read. Writes go through snapshot() + save() inside
event_tracking, so they appear in the changelog under the sync user. IP links are only ever added, never removed, so
links made by hand survive.
"""

import logging
import uuid
from contextlib import nullcontext

from django.conf import settings
from django.db import transaction
from django.test import RequestFactory
from django.utils import timezone

from .dns import record_values
from .models import DnsRecord

logger = logging.getLogger(__name__)

CHANGELOG_MESSAGE = "Synced from VitalQIP"
FIELDS = ("zone", "name", "rr_type", "target", "data", "ttl", "publishing")


def plugin_settings():
    return settings.PLUGINS_CONFIG.get("netbox_vitalqip", {})


def sync_user(user=None):
    """The user changes are logged as: the one who started the sync, else the `dns_sync_user` setting."""
    if user is not None and getattr(user, "is_authenticated", False):
        return user
    username = plugin_settings().get("dns_sync_user")
    if not username:
        return None
    from users.models import User

    return User.objects.filter(username=username).first()


def _tracking(user):
    """event_tracking for `user` (changelog); without a user changes are made but not logged."""
    if user is None:
        logger.warning("No dns_sync_user configured: DNS record changes are not change-logged")
        return nullcontext()
    from netbox.context_managers import event_tracking

    request = RequestFactory().get("/")
    request.user = user
    request.id = uuid.uuid4()
    return event_tracking(request)


def _save(obj):
    obj._changelog_message = CHANGELOG_MESSAGE
    obj.full_clean()
    obj.save()


def sync_zone(zone: str, rows: list, user=None, log=logger) -> dict:
    """Apply QIP's `rows` (rr.json list) for `zone`. Returns counts."""
    summary = {"zone": zone, "created": 0, "updated": 0, "deleted": 0, "unchanged": 0, "linked": 0, "skipped": 0}
    now = timezone.now()
    with transaction.atomic(), _tracking(user):
        existing = {r.qip_id: r for r in DnsRecord.objects.filter(zone=record_values({}, zone)["zone"])}
        seen = set()
        for rr in rows:
            qip_id = rr.get("rrId")
            if not isinstance(qip_id, int) or qip_id <= 0 or rr.get("tombstoned"):
                summary["skipped"] += 1
                continue
            values = record_values(rr, zone)
            if not values["rr_type"] or not values["name"]:
                summary["skipped"] += 1
                continue
            seen.add(qip_id)
            record = existing.get(qip_id)
            if record is None:
                record = DnsRecord(qip_id=qip_id, last_synced=now, **values)
                _save(record)
                summary["created"] += 1
            elif any(getattr(record, f) != v for f, v in values.items()):
                record.snapshot()
                for field, value in values.items():
                    setattr(record, field, value)
                record.last_synced = now
                _save(record)
                summary["updated"] += 1
            else:
                summary["unchanged"] += 1
                DnsRecord.objects.filter(pk=record.pk).update(last_synced=now)  # not a change worth logging
            summary["linked"] += record.link_ips()
        for qip_id, record in existing.items():
            if qip_id not in seen and qip_id is not None:
                record.snapshot()
                record._changelog_message = CHANGELOG_MESSAGE
                record.delete()
                summary["deleted"] += 1
    log.info(
        "%(zone)s: %(created)s created, %(updated)s updated, %(deleted)s deleted, %(unchanged)s unchanged, "
        "%(linked)s IP links added, %(skipped)s skipped",
        summary,
    )
    return summary


def sync_all(user=None, client=None, log=logger) -> list:
    """Fetch and sync every configured zone. A zone QIP fails to return is left untouched."""
    zones = plugin_settings().get("dns_zones") or []
    if not zones:
        log.info("No dns_zones configured, nothing to sync")
        return []
    if client is None:
        from .qip_client import get_client

        client = get_client()
    if client is None:
        raise RuntimeError("VitalQIP is not configured (qip_url, qip_username, qip_password)")
    user = sync_user(user)
    results = []
    for zone in zones:
        rows = client.get_zone_records(zone)
        if rows is None:
            log.error("%s: could not read records from VitalQIP, zone left unchanged", zone)
            results.append({"zone": zone, "error": "could not read records from VitalQIP"})
            continue
        results.append(sync_zone(zone, rows, user=user, log=log))
    return results
