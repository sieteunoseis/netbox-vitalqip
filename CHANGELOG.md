# Changelog

All notable changes to this project will be documented in this file.

## [0.3.0] - 2026-12-03

### Added
- **DNS Records** (IPAM menu): `DnsRecord` model synced read-only from VitalQIP for the zones in `dns_zones`, keyed on QIP's record ID; created/updated/deleted to match QIP and change-logged as `dns_sync_user`. IP links are only added, never removed, so hand-made links survive
- Scheduled background job "VitalQIP DNS sync" every `dns_sync_interval` minutes (0 = manual only) plus a **Sync now** button
- DNS records list/detail views, filters, global search, REST API (`dns-records/`) and a DNS records panel on IP address pages
- Migration 0003 (`DnsRecord`)

### Changed
- `min_version` 4.7.6

## [0.2.3] - 2026-12-03

### Fixed
- VitalQIP sessions can expire before the plugin's 10-minute token cache; every QIP call now logs in again and retries once on "Access denied" instead of silently returning nothing (prefix search showed "No networks or subnets found" for a subnet that exists)
- A failed subnet search is no longer cached as an empty result for 5 minutes

## [0.2.2] - 2026-12-03

### Added
- **IP Mask Audit** page (IPAM menu): every NetBox IP whose mask differs from the most specific prefix containing it (same VRF), grouped as host /32 inside a subnet, IP wider than its subnet, IP narrower than its prefix (subnet probably missing) and container-only. "Fix Selected" sets the mask to the prefix length (needs `ipam.change_ipaddress`) and is offered only for the first two groups; the others point you to importing the subnet. Reads and writes NetBox only, never VitalQIP
- Prefix import preview: "NetBox match" column per network/subnet — devices with an interface IP inside the prefix (green), devices whose name appears in the QIP name (yellow, fuzzy) and the site whose name/slug matches the QIP name's leading capitals, e.g. "CHHa3c2 …" → CHH (grey, fuzzy)

## [0.2.1] - 2026-12-03

### Fixed
- Prefix import search returned at most 25 networks (VitalQIP's default page size); it now requests up to 5000 (`10.*` = 236 networks)

### Added
- Prefix import search also returns VitalQIP **subnets** inside the matching networks (e.g. `10.127.255.*` finds the 10.127.255.0/24 "CHN Loopbacks" subnet of network 10.127.0.0/16), shown with a Network/Subnet badge. Subnets are searched only when the pattern fixes two or more octets, because broad subnet searches time out

## [0.2.0] - 2026-11-17

### Added
- `tab_weight` setting (default `9007`) to control where this plugin's tab sits on object pages, so tab order can be set in config instead of code
- `top_level_menu` setting (default `True`); set `False` to list this plugin's menu items under the shared "Plugins" menu instead of its own top-level sidebar menu

### Changed
- Plugin display name shortened to "VitalQIP" (was "NetBox VitalQIP") so it matches the sidebar menu label

