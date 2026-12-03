"""List, detail, edit and delete views of DNS records, plus "Sync now" and "Link matching IPs"."""

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect
from netbox.object_actions import BulkDelete, BulkEdit, BulkExport
from netbox.views import generic
from utilities.views import register_model_view

from . import dns_forms, filtersets, tables
from .models import DnsRecord


@register_model_view(DnsRecord, "list", path="", detail=False)
class DnsRecordListView(generic.ObjectListView):
    queryset = DnsRecord.objects.prefetch_related("ip_addresses", "tags")
    table = tables.DnsRecordTable
    filterset = filtersets.DnsRecordFilterSet
    filterset_form = dns_forms.DnsRecordFilterForm
    template_name = "netbox_vitalqip/dnsrecord_list.html"
    actions = (BulkExport, BulkEdit, BulkDelete)  # no Add/Import: records come from VitalQIP

    def get_extra_context(self, request):
        from .jobs import DnsSyncJob

        return {"last_sync": DnsSyncJob.get_jobs().order_by("-created").first()}


@register_model_view(DnsRecord)
class DnsRecordView(generic.ObjectView):
    queryset = DnsRecord.objects.prefetch_related("ip_addresses")

    def get_extra_context(self, request, instance):
        linked = set(instance.ip_addresses.values_list("pk", flat=True))
        return {
            "ip_addresses": instance.ip_addresses.restrict(request.user, "view").select_related("vrf", "tenant"),
            "unlinked_matches": [ip for ip in instance.matching_ips() if ip.pk not in linked],
            "same_name": DnsRecord.objects.filter(name=instance.name).exclude(pk=instance.pk),
        }


@register_model_view(DnsRecord, "edit")
class DnsRecordEditView(generic.ObjectEditView):
    queryset = DnsRecord.objects.all()
    form = dns_forms.DnsRecordForm


@register_model_view(DnsRecord, "delete")
class DnsRecordDeleteView(generic.ObjectDeleteView):
    queryset = DnsRecord.objects.all()


@register_model_view(DnsRecord, "bulk_edit", path="edit", detail=False)
class DnsRecordBulkEditView(generic.BulkEditView):
    queryset = DnsRecord.objects.all()
    filterset = filtersets.DnsRecordFilterSet
    table = tables.DnsRecordTable
    form = dns_forms.DnsRecordBulkEditForm


@register_model_view(DnsRecord, "bulk_delete", path="delete", detail=False)
class DnsRecordBulkDeleteView(generic.BulkDeleteView):
    queryset = DnsRecord.objects.all()
    filterset = filtersets.DnsRecordFilterSet
    table = tables.DnsRecordTable


@register_model_view(DnsRecord, "link_ips", path="link-ips")
class DnsRecordLinkIpsView(generic.ObjectView):
    """POST: add the matching IP addresses to the record."""

    queryset = DnsRecord.objects.all()

    def get(self, request, pk):
        return redirect(get_object_or_404(self.queryset, pk=pk).get_absolute_url())

    def post(self, request, pk):
        record = get_object_or_404(DnsRecord.objects.restrict(request.user, "change"), pk=pk)
        added = record.link_ips()
        messages.success(request, f"Linked {added} IP address(es)." if added else "No new matching IP addresses.")
        return redirect(record.get_absolute_url())
