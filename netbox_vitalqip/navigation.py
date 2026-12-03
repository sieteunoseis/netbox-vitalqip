"""
Navigation menu for NetBox VitalQIP plugin.
"""

from django.conf import settings
from netbox.plugins import PluginMenu, PluginMenuItem

_menu = PluginMenu(
    label="VitalQIP",
    groups=(
        (
            "IPAM",
            (
                PluginMenuItem(
                    link="plugins:netbox_vitalqip:dnsrecord_list",
                    link_text="DNS Records",
                    permissions=["netbox_vitalqip.view_dnsrecord"],
                ),
                PluginMenuItem(
                    link="plugins:netbox_vitalqip:prefix_import",
                    link_text="Import from QIP",
                    permissions=["ipam.add_ipaddress"],
                ),
                PluginMenuItem(
                    link="plugins:netbox_vitalqip:mask_audit",
                    link_text="IP Mask Audit",
                    permissions=["ipam.view_ipaddress"],
                ),
            ),
        ),
        (
            "Settings",
            (
                PluginMenuItem(
                    link="plugins:netbox_vitalqip:settings",
                    link_text="Configuration",
                    permissions=["netbox_vitalqip.configure_vitalqip"],
                ),
            ),
        ),
    ),
    icon_class="mdi mdi-ip-network",
)


# top_level_menu=False puts this plugin's items under the shared "Plugins" menu
# (grouped by plugin name) instead of its own top-level sidebar menu.
if settings.PLUGINS_CONFIG.get("netbox_vitalqip", {}).get("top_level_menu", True):
    menu = _menu
else:
    menu_items = tuple(item for group in _menu.groups for item in group.items)
