"""DNS records synced from VitalQIP (run with manage.py test netbox_vitalqip). QIP is never contacted."""

from unittest import mock

from core.models import ObjectChange
from django.test import TestCase, override_settings
from django.urls import reverse
from ipam.models import IPAddress
from rest_framework.test import APIClient
from users.models import User

from netbox_vitalqip.dns import qualify, record_values
from netbox_vitalqip.dns_sync import sync_all, sync_zone
from netbox_vitalqip.models import DnsRecord

ZONE = "example.com"


def rr(rr_id, owner, rr_type, *data, **extra):
    row = {"rrId": rr_id, "owner": owner, "rrType": rr_type, "ttl": 3600, "publishing": "ALWAYS", "tombstoned": 0}
    row.update({f"data{i + 1}": d for i, d in enumerate(data)})
    row.update(extra)
    return row


class ValuesTest(TestCase):
    def test_qualify(self):
        self.assertEqual(qualify("app", ZONE), "app.example.com")
        self.assertEqual(qualify("APP.example.com", ZONE), "app.example.com")  # already in the zone
        self.assertEqual(qualify("example.com", ZONE), "example.com")  # apex
        self.assertEqual(qualify("host.other.org.", ZONE), "host.other.org")  # absolute
        self.assertEqual(qualify("ns-sc", ZONE), "ns-sc.example.com")  # relative target

    def test_record_values_per_type(self):
        self.assertEqual(
            record_values(rr(1, "app", "CNAME", "app.gslb.example.com."), ZONE)["target"], "app.gslb.example.com"
        )
        mx = record_values(rr(2, "example.com", "MX", "10", "mail.example.com."), ZONE)
        self.assertEqual(
            (mx["name"], mx["target"], mx["data"]), ("example.com", "mail.example.com", ["10", "mail.example.com."])
        )
        srv = record_values(rr(3, "_sip._udp", "SRV", "10", "20", "5060", "pbx1.example.com."), ZONE)
        self.assertEqual((srv["name"], srv["target"]), ("_sip._udp.example.com", "pbx1.example.com"))
        self.assertEqual(record_values(rr(4, "clock", "A", "192.0.2.10"), ZONE)["target"], "192.0.2.10")
        self.assertEqual(record_values(rr(5, "txt", "TXT", '"v=spf1 -all"'), ZONE)["target"], "")
        self.assertEqual(record_values(rr(6, "share", "NS", "share-sc"), ZONE)["target"], "share-sc.example.com")


class SyncTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user("dnssync")
        cls.vip_a = IPAddress.objects.create(address="10.0.0.1/32", role="vip", dns_name="app.example.com")
        cls.vip_b = IPAddress.objects.create(address="10.0.1.1/32", role="vip", dns_name="app.gslb.example.com")
        cls.mail = IPAddress.objects.create(address="10.0.2.1/24", dns_name="mail.example.com")
        cls.clock = IPAddress.objects.create(address="192.0.2.10/24")
        cls.other = IPAddress.objects.create(address="10.0.3.1/32", role="vip", dns_name="appx.example.com")

    def rows(self):
        return [
            rr(1, "app", "CNAME", "app.gslb.example.com."),
            rr(2, "example.com", "MX", "10", "mail.example.com."),
            rr(3, "clock", "A", "192.0.2.10"),
            rr(4, "txt", "TXT", '"hello"'),
            rr(5, "gone", "A", "192.0.2.99", tombstoned=1),
        ]

    def test_create_and_link(self):
        summary = sync_zone(ZONE, self.rows(), user=self.user)
        self.assertEqual((summary["created"], summary["skipped"]), (4, 1))
        cname = DnsRecord.objects.get(qip_id=1)
        self.assertEqual(set(cname.ip_addresses.all()), {self.vip_a, self.vip_b})  # own name + GSLB label, not appx
        self.assertEqual(list(DnsRecord.objects.get(qip_id=2).ip_addresses.all()), [self.mail])
        self.assertEqual(list(DnsRecord.objects.get(qip_id=3).ip_addresses.all()), [self.clock])
        self.assertFalse(DnsRecord.objects.get(qip_id=4).ip_addresses.exists())
        changes = ObjectChange.objects.filter(changed_object_type__model="dnsrecord")
        self.assertEqual(changes.count(), 4)
        self.assertEqual(set(changes.values_list("user_name", flat=True)), {"dnssync"})

    def test_update_delete_unchanged_and_manual_links_survive(self):
        sync_zone(ZONE, self.rows(), user=self.user)
        manual = IPAddress.objects.create(address="10.9.9.9/32")
        DnsRecord.objects.get(qip_id=4).ip_addresses.add(manual)
        rows = self.rows()
        rows[2] = rr(3, "clock", "A", "192.0.2.11")  # changed address
        del rows[1]  # MX removed in QIP
        summary = sync_zone(ZONE, rows, user=self.user)
        self.assertEqual(
            (summary["created"], summary["updated"], summary["deleted"], summary["unchanged"]), (0, 1, 1, 2)
        )
        self.assertFalse(DnsRecord.objects.filter(qip_id=2).exists())
        self.assertEqual(DnsRecord.objects.get(qip_id=3).target, "192.0.2.11")
        self.assertEqual(list(DnsRecord.objects.get(qip_id=4).ip_addresses.all()), [manual])
        self.assertEqual(
            ObjectChange.objects.filter(changed_object_type__model="dnsrecord", action="update").count(), 1
        )

    def test_other_zones_untouched(self):
        DnsRecord.objects.create(zone="other.org", name="x.other.org", rr_type="A", target="192.0.2.1", qip_id=99)
        sync_zone(ZONE, [], user=self.user)
        self.assertTrue(DnsRecord.objects.filter(qip_id=99).exists())

    @override_settings(PLUGINS_CONFIG={"netbox_vitalqip": {"dns_zones": [ZONE], "dns_sync_user": "dnssync"}})
    def test_failed_read_leaves_zone_alone(self):
        sync_zone(ZONE, self.rows(), user=self.user)
        client = mock.Mock(get_zone_records=mock.Mock(return_value=None))
        results = sync_all(client=client)
        self.assertIn("error", results[0])
        self.assertEqual(DnsRecord.objects.count(), 4)

    @override_settings(PLUGINS_CONFIG={"netbox_vitalqip": {"dns_zones": [ZONE], "dns_sync_user": "dnssync"}})
    def test_sync_all_uses_configured_user(self):
        client = mock.Mock(get_zone_records=mock.Mock(return_value=self.rows()))
        self.assertEqual(sync_all(client=client)[0]["created"], 4)
        client.get_zone_records.assert_called_once_with(ZONE)


class ViewsTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_superuser("admin", "admin@example.com", "pw")
        cls.vip = IPAddress.objects.create(address="10.0.0.1/32", role="vip", dns_name="app.example.com")
        sync_zone(ZONE, [rr(1, "reports", "CNAME", "app.example.com."), rr(2, "reports", "TXT", '"x"')], user=cls.admin)
        cls.record = DnsRecord.objects.get(qip_id=1)

    def setUp(self):
        self.client.force_login(self.admin)

    def test_pages(self):
        for url in (
            reverse("plugins:netbox_vitalqip:dnsrecord_list"),
            reverse("plugins:netbox_vitalqip:dnsrecord_list") + "?rr_type=CNAME&q=reports",
            self.record.get_absolute_url(),
            reverse("plugins:netbox_vitalqip:dnsrecord_edit", args=[self.record.pk]),
            reverse("ipam:ipaddress", args=[self.vip.pk]),
        ):
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 200)
        self.assertContains(self.client.get(reverse("ipam:ipaddress", args=[self.vip.pk])), "reports.example.com")

    def test_link_ips(self):
        self.record.ip_addresses.clear()
        self.client.post(reverse("plugins:netbox_vitalqip:dnsrecord_link_ips", args=[self.record.pk]))
        self.assertEqual(list(self.record.ip_addresses.all()), [self.vip])

    @override_settings(PLUGINS_CONFIG={"netbox_vitalqip": {"dns_zones": [ZONE]}})
    def test_sync_now_queues_job(self):
        with mock.patch("netbox_vitalqip.jobs.DnsSyncJob.enqueue", return_value=mock.Mock(pk=7)) as enqueue:
            r = self.client.post(reverse("plugins:netbox_vitalqip:dns_sync"))
        self.assertEqual(r.status_code, 302)
        enqueue.assert_called_once_with(user=self.admin)

    def test_api_read_and_patch_links_only(self):
        api = APIClient()
        api.force_authenticate(self.admin)
        url = reverse("plugins-api:netbox_vitalqip-api:dnsrecord-list")
        data = api.get(url, {"rr_type": "CNAME", "ip_address_id": self.vip.pk}).json()
        self.assertEqual(data["count"], 1)
        detail = reverse("plugins-api:netbox_vitalqip-api:dnsrecord-detail", args=[self.record.pk])
        r = api.patch(detail, {"name": "changed.example.com", "description": "note"}, format="json")
        self.assertEqual(r.status_code, 200, r.content)
        self.record.refresh_from_db()
        self.assertEqual((self.record.name, self.record.description), ("reports.example.com", "note"))
        self.assertEqual(api.post(url, {"name": "x"}, format="json").status_code, 405)
