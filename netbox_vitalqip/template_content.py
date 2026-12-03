from netbox.plugins import PluginTemplateExtension

from .models import DnsRecord


class IPAddressDnsRecords(PluginTemplateExtension):
    """DNS records (from VitalQIP) pointing at an IP address."""

    models = ["ipam.ipaddress"]

    def right_page(self):
        request = self.context["request"]
        if not request.user.has_perm("netbox_vitalqip.view_dnsrecord"):
            return ""
        records = DnsRecord.objects.restrict(request.user, "view").filter(ip_addresses=self.context["object"])
        if not records.exists():
            return ""
        return self.render("netbox_vitalqip/inc/ip_dns_records.html", extra_context={"records": records})


template_extensions = [IPAddressDnsRecords]
