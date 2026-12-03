"""Forms of DNS records. QIP owns name, type and data; NetBox edits only the IP links and its own fields."""

from django import forms
from ipam.models import IPAddress
from netbox.forms import PrimaryModelBulkEditForm, PrimaryModelFilterSetForm, PrimaryModelForm
from utilities.forms.fields import DynamicModelMultipleChoiceField, TagFilterField
from utilities.forms.rendering import FieldSet

from .models import DnsRecord, DnsRecordTypeChoices

__all__ = ("DnsRecordBulkEditForm", "DnsRecordFilterForm", "DnsRecordForm")


class DnsRecordForm(PrimaryModelForm):
    ip_addresses = DynamicModelMultipleChoiceField(
        queryset=IPAddress.objects.all(),
        required=False,
        label="IP addresses",
        help_text=(
            "The IP addresses this record points at. The sync adds matches automatically and never removes links."
        ),
    )

    fieldsets = (FieldSet("ip_addresses", "description", "tags", name="DNS record"),)

    class Meta:
        model = DnsRecord
        fields = ("ip_addresses", "description", "owner", "comments", "tags")


class DnsRecordBulkEditForm(PrimaryModelBulkEditForm):
    model = DnsRecord
    description = forms.CharField(max_length=200, required=False)
    fieldsets = (FieldSet("description"),)
    nullable_fields = ("description",)


class DnsRecordFilterForm(PrimaryModelFilterSetForm):
    model = DnsRecord
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("rr_type", "zone", "has_ip_addresses", name="DNS"),
    )
    rr_type = forms.MultipleChoiceField(choices=DnsRecordTypeChoices, required=False, label="Type")
    zone = forms.CharField(required=False)
    has_ip_addresses = forms.NullBooleanField(
        required=False,
        label="Has IP addresses",
        widget=forms.Select(choices=[("", "---------"), ("true", "Yes"), ("false", "No")]),
    )
    tag = TagFilterField(model)
