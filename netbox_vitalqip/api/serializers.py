from ipam.api.serializers import IPAddressSerializer
from ipam.models import IPAddress
from netbox.api.fields import ChoiceField, SerializedPKRelatedField
from netbox.api.serializers import PrimaryModelSerializer
from rest_framework import serializers

from ..models import DnsRecord, DnsRecordTypeChoices


class DnsRecordSerializer(PrimaryModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name="plugins-api:netbox_vitalqip-api:dnsrecord-detail")
    rr_type = ChoiceField(choices=DnsRecordTypeChoices, read_only=True)
    ip_addresses = SerializedPKRelatedField(
        queryset=IPAddress.objects.all(), serializer=IPAddressSerializer, nested=True, required=False, many=True
    )

    class Meta:
        model = DnsRecord
        fields = (
            "id",
            "url",
            "display",
            "zone",
            "name",
            "rr_type",
            "target",
            "data",
            "value",
            "ttl",
            "publishing",
            "qip_id",
            "last_synced",
            "ip_addresses",
            "description",
            "owner",
            "comments",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        read_only_fields = ("zone", "name", "target", "data", "value", "ttl", "publishing", "qip_id", "last_synced")
        brief_fields = ("id", "url", "display", "name", "rr_type", "target", "description")
