from django.db import models
from django.urls import reverse
from netbox.models import PrimaryModel
from utilities.choices import ChoiceSet


class Vitalqip(models.Model):
    """Unmanaged model to register custom permissions for the VitalQIP plugin."""

    # Excluded from NetBox's /core/system/ object-count loop; the model has no DB table.
    _netbox_private = True

    class Meta:
        managed = False
        default_permissions = ()
        permissions = (("configure_vitalqip", "Can configure VitalQIP plugin settings"),)


class DnsRecordTypeChoices(ChoiceSet):
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    MX = "MX"
    NS = "NS"
    PTR = "PTR"
    SRV = "SRV"
    TXT = "TXT"

    CHOICES = (
        (A, "A", "blue"),
        (AAAA, "AAAA", "blue"),
        (CNAME, "CNAME", "orange"),
        (MX, "MX", "purple"),
        (NS, "NS", "teal"),
        (PTR, "PTR", "gray"),
        (SRV, "SRV", "green"),
        (TXT, "TXT", "gray"),
    )


class DnsRecord(PrimaryModel):
    """
    A DNS resource record of a VitalQIP zone, kept in sync from QIP (see dns_sync.py). QIP owns name, type, data, TTL
    and publishing; NetBox adds the IP addresses the record points at (CNAME/MX/NS/SRV target or A address), which can
    also be linked by hand.
    """

    zone = models.CharField(verbose_name="zone", max_length=255, db_index=True)
    name = models.CharField(verbose_name="name", max_length=255, db_index=True, help_text="Fully qualified owner name")
    rr_type = models.CharField(verbose_name="type", max_length=10, choices=DnsRecordTypeChoices)
    target = models.CharField(
        verbose_name="target",
        max_length=255,
        blank=True,
        help_text="Host name the record points at (CNAME, MX, NS, SRV, PTR) or the address (A, AAAA)",
    )
    data = models.JSONField(verbose_name="data", default=list, blank=True, help_text="QIP data fields, in order")
    ttl = models.IntegerField(verbose_name="TTL", null=True, blank=True)
    publishing = models.CharField(verbose_name="publishing", max_length=20, blank=True)
    qip_id = models.BigIntegerField(verbose_name="QIP record ID", unique=True, null=True, blank=True)
    last_synced = models.DateTimeField(verbose_name="last synced", null=True, blank=True)
    ip_addresses = models.ManyToManyField(
        to="ipam.IPAddress",
        related_name="dns_records",
        blank=True,
        verbose_name="IP addresses",
        help_text="The IP addresses this record points at",
    )

    class Meta:
        ordering = ("zone", "name", "rr_type", "pk")
        verbose_name = "DNS record"
        verbose_name_plural = "DNS records"

    def __str__(self):
        return f"{self.name} {self.rr_type}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_vitalqip:dnsrecord", args=[self.pk])

    def get_rr_type_color(self):
        return DnsRecordTypeChoices.colors.get(self.rr_type)

    @property
    def value(self) -> str:
        """The record data as in a zone file, e.g. "10 mx.example.com" for MX."""
        return " ".join(str(d) for d in self.data) if self.data else self.target

    def matching_ips(self):
        from .dns import matching_ips

        return matching_ips(self)

    def link_ips(self) -> int:
        """Add the matching IP addresses to ip_addresses (never removes any); returns how many were added."""
        current = set(self.ip_addresses.values_list("pk", flat=True))
        new = [ip for ip in self.matching_ips() if ip.pk not in current]
        if new:
            self.ip_addresses.add(*new)
        return len(new)
