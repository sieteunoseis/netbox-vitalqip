from netbox.api.routers import NetBoxRouter

from .views import DnsRecordViewSet

router = NetBoxRouter()
router.register("dns-records", DnsRecordViewSet)
urlpatterns = router.urls
