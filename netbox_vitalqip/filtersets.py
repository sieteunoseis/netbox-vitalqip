import django_filters
from django.db.models import Q
from ipam.models import IPAddress
from netbox.filtersets import PrimaryModelFilterSet

from .models import DnsRecord, DnsRecordTypeChoices

__all__ = ("DnsRecordFilterSet",)


class DnsRecordFilterSet(PrimaryModelFilterSet):
    rr_type = django_filters.MultipleChoiceFilter(choices=DnsRecordTypeChoices)
    zone = django_filters.MultipleChoiceFilter(
        choices=lambda: [(z, z) for z in DnsRecord.objects.values_list("zone", flat=True).distinct().order_by("zone")]
    )
    ip_address_id = django_filters.ModelMultipleChoiceFilter(
        field_name="ip_addresses", queryset=IPAddress.objects.all(), label="IP address (ID)"
    )
    has_ip_addresses = django_filters.BooleanFilter(method="filter_has_ip_addresses", label="Has IP addresses")

    class Meta:
        model = DnsRecord
        fields = ("id", "name", "target", "rr_type", "zone", "publishing", "qip_id", "description")

    def filter_has_ip_addresses(self, queryset, name, value):
        return queryset.filter(ip_addresses__isnull=not value).distinct()

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) | Q(target__icontains=value) | Q(description__icontains=value)
        ).distinct()
