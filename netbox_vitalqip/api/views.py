from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets
from ..models import DnsRecord
from .serializers import DnsRecordSerializer


class DnsRecordViewSet(NetBoxModelViewSet):
    """DNS records synced from VitalQIP. QIP owns the record fields; only IP links and NetBox fields are writable."""

    queryset = DnsRecord.objects.prefetch_related("ip_addresses", "tags")
    serializer_class = DnsRecordSerializer
    filterset_class = filtersets.DnsRecordFilterSet
    http_method_names = ["get", "patch", "put", "delete", "head", "options"]
