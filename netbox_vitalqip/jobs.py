"""Background job syncing DNS records from VitalQIP (every `dns_sync_interval` minutes; 0 = manual only)."""

from django.conf import settings
from netbox.jobs import JobRunner, system_job

from .dns_sync import sync_all

INTERVAL = int(settings.PLUGINS_CONFIG.get("netbox_vitalqip", {}).get("dns_sync_interval", 60) or 0)


class DnsSyncJob(JobRunner):
    class Meta:
        name = "VitalQIP DNS sync"

    def run(self, *args, **kwargs):
        results = sync_all(user=self.job.user, log=self.logger)
        self.job.data = {"zones": results}
        errors = [r for r in results if r.get("error")]
        if errors:
            raise RuntimeError("; ".join(f"{r['zone']}: {r['error']}" for r in errors))


if INTERVAL > 0 and settings.PLUGINS_CONFIG.get("netbox_vitalqip", {}).get("dns_zones"):
    DnsSyncJob = system_job(interval=INTERVAL)(DnsSyncJob)
