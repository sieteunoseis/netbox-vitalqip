from netbox.search import SearchIndex, register_search

from .models import DnsRecord


@register_search
class DnsRecordIndex(SearchIndex):
    model = DnsRecord
    fields = (("name", 100), ("target", 200), ("description", 500))
    display_attrs = ("rr_type", "target", "zone", "description")
