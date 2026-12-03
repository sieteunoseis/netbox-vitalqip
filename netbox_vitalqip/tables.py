import django_tables2 as tables
from netbox.tables import NetBoxTable, columns

from .models import DnsRecord

__all__ = ("DnsRecordTable",)


class DnsRecordTable(NetBoxTable):
    name = tables.Column(linkify=True)
    rr_type = columns.ChoiceFieldColumn(verbose_name="Type")
    value = tables.Column(verbose_name="Data", orderable=False)
    ip_addresses = columns.ManyToManyColumn(linkify_item=True, verbose_name="IP addresses")
    tags = columns.TagColumn(url_name="plugins:netbox_vitalqip:dnsrecord_list")

    class Meta(NetBoxTable.Meta):
        model = DnsRecord
        fields = (
            "pk",
            "id",
            "name",
            "rr_type",
            "value",
            "target",
            "zone",
            "ttl",
            "publishing",
            "ip_addresses",
            "qip_id",
            "last_synced",
            "description",
            "tags",
            "created",
            "last_updated",
        )
        default_columns = ("name", "rr_type", "value", "ip_addresses", "publishing")
