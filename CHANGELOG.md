# Changelog

All notable changes to this project will be documented in this file.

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

