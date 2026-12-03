"""
IP mask audit: IP addresses whose mask differs from their smallest parent prefix.

An IP's mask should normally equal the prefix length of the most specific prefix
that contains it (same VRF). A mismatch usually means either the IP was created
with a guessed mask (e.g. /32 before the subnet existed) or the real subnet has
not been imported yet and only a container (e.g. a /16) holds the IP.
"""

import logging

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.shortcuts import redirect, render
from django.views import View
from ipam.models import IPAddress, Prefix

logger = logging.getLogger(__name__)

ISSUE_HOST = "host"
ISSUE_SHORTER = "shorter"
ISSUE_LONGER = "longer"
ISSUE_CONTAINER = "container"
ISSUE_LABELS = {
    ISSUE_HOST: "Host /32 (/128) inside a subnet",
    ISSUE_SHORTER: "IP mask wider than its subnet",
    ISSUE_LONGER: "IP mask narrower than prefix (subnet may be missing)",
    ISSUE_CONTAINER: "Only a container holds it (subnet not in NetBox)",
}
# Safe to rewrite the IP's mask to the prefix length. "longer" usually means NetBox lacks the
# real, more specific subnet (e.g. a /24 IP inside a /20), so changing the IP would be wrong.
FIXABLE_ISSUES = {ISSUE_HOST, ISSUE_SHORTER}


def _bits(version):
    return 32 if version == 4 else 128


def find_mask_mismatches():
    """Return (rows, unparented_count, checked_count). Each row describes one mismatched IP."""
    # (vrf_id, version) -> {prefixlen: {network_int: prefix}}
    index = {}
    for p in Prefix.objects.only("id", "prefix", "vrf_id", "status", "description"):
        net = p.prefix
        index.setdefault((p.vrf_id, net.version), {}).setdefault(net.prefixlen, {})[int(net.network)] = p
    lengths = {key: sorted(v.keys(), reverse=True) for key, v in index.items()}

    rows = []
    unparented = 0
    checked = 0
    ips = IPAddress.objects.select_related("vrf", "assigned_object_type")
    for ip in ips:
        checked += 1
        addr = ip.address
        key = (ip.vrf_id, addr.version)
        bits = _bits(addr.version)
        ip_int = int(addr.ip)
        parent = None
        for plen in lengths.get(key, []):
            mask = ((1 << bits) - 1) ^ ((1 << (bits - plen)) - 1)
            parent = index[key][plen].get(ip_int & mask)
            if parent is not None:
                break
        if parent is None:
            unparented += 1
            continue
        if parent.prefix.prefixlen == addr.prefixlen:
            continue

        if parent.status == "container":
            issue = ISSUE_CONTAINER
        elif addr.prefixlen == bits:
            issue = ISSUE_HOST
        elif addr.prefixlen < parent.prefix.prefixlen:
            issue = ISSUE_SHORTER
        else:
            issue = ISSUE_LONGER

        rows.append(
            {
                "ip": ip,
                "parent": parent,
                "issue": issue,
                "issue_label": ISSUE_LABELS[issue],
                "suggested": f"{addr.ip}/{parent.prefix.prefixlen}",
                "fixable": issue in FIXABLE_ISSUES,
                "interface": None,
                "owner": None,
            }
        )
    _attach_owners(rows)
    rows.sort(key=lambda r: (r["ip"].address.version, int(r["ip"].address.ip)))
    return rows, unparented, checked


def _attach_owners(rows):
    """Resolve assigned interfaces and their device/VM in two queries instead of one per row."""
    from dcim.models import Interface
    from virtualization.models import VMInterface

    wanted = {"interface": set(), "vminterface": set()}
    for r in rows:
        ct = r["ip"].assigned_object_type
        if ct is not None and ct.model in wanted and r["ip"].assigned_object_id:
            wanted[ct.model].add(r["ip"].assigned_object_id)
    found = {
        "interface": Interface.objects.select_related("device").in_bulk(wanted["interface"]),
        "vminterface": VMInterface.objects.select_related("virtual_machine").in_bulk(wanted["vminterface"]),
    }
    for r in rows:
        ct = r["ip"].assigned_object_type
        iface = found.get(ct.model, {}).get(r["ip"].assigned_object_id) if ct is not None else None
        if iface is not None:
            r["interface"] = iface
            r["owner"] = getattr(iface, "device", None) or getattr(iface, "virtual_machine", None)


class MaskAuditView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """List IPs whose mask differs from their smallest parent prefix, with a bulk fix."""

    permission_required = ("ipam.view_ipaddress", "ipam.view_prefix")
    template_name = "netbox_vitalqip/mask_audit.html"

    def get(self, request):
        issue = request.GET.get("issue", "")
        q = request.GET.get("q", "").strip().lower()

        rows, unparented, checked = find_mask_mismatches()
        counts = {k: 0 for k in ISSUE_LABELS}
        for r in rows:
            counts[r["issue"]] += 1

        if issue in ISSUE_LABELS:
            rows = [r for r in rows if r["issue"] == issue]
        if q:
            rows = [
                r
                for r in rows
                if q in str(r["ip"].address).lower()
                or q in (r["ip"].dns_name or "").lower()
                or q in str(r["owner"] or "").lower()
                or q in (r["parent"].description or "").lower()
            ]

        return render(
            request,
            self.template_name,
            {
                "rows": rows,
                "issue": issue,
                "q": request.GET.get("q", ""),
                "issue_choices": [(k, v, counts[k]) for k, v in ISSUE_LABELS.items()],
                "total_mismatched": sum(counts.values()),
                "unparented": unparented,
                "checked": checked,
                "can_fix": request.user.has_perm("ipam.change_ipaddress"),
            },
        )


class MaskAuditFixView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Set the selected IPs' mask to their smallest parent prefix's length."""

    permission_required = "ipam.change_ipaddress"

    def post(self, request):
        ids = [int(i) for i in request.POST.getlist("ip_ids") if i.isdigit()]
        back = request.POST.get("return_url") or "plugins:netbox_vitalqip:mask_audit"
        if not ids:
            messages.warning(request, "No IP addresses selected.")
            return redirect(back) if back.startswith("/") else redirect(back)

        wanted = set(ids)
        fixed, failed = [], []
        for row in find_mask_mismatches()[0]:
            ip = row["ip"]
            if ip.pk not in wanted or not row["fixable"]:
                continue
            old = str(ip.address)
            try:
                ip.snapshot()
                ip.address = row["suggested"]
                ip.full_clean()
                ip.save()
                fixed.append(f"{old} → {ip.address}")
            except Exception as e:  # validation (e.g. duplicate) or DB error: report, keep going
                logger.warning(f"Mask audit fix failed for {old}: {e}")
                failed.append(f"{old}: {e}")

        if fixed:
            messages.success(request, f"Updated {len(fixed)} IP address(es): " + ", ".join(fixed[:10]))
        if failed:
            messages.error(request, f"{len(failed)} could not be updated: " + "; ".join(failed[:5]))
        if not fixed and not failed:
            messages.info(request, "Nothing to update (selection already matches, or only containers hold it).")
        return redirect(back)
