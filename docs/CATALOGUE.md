# FortiPrint detection catalogue

What FortiPrint looks for in FortiGate traffic logs, what it covers only in part, and what traffic logs cannot show. Generated from fortiprint/catalogue.json by `fortiprint catalogue --markdown`.

| Id | Title | Kind | Coverage | Signal or rule | Feeds pattern | Settings | Note |
|---|---|---|---|---|---|---|---|
| DET-001 | Session unlike the baseline (OUTLIER) | detection | covered | nearest baseline similarity below the outlier threshold (the cap-boundary threshold for cap-boundary sessions) | - | outlier_threshold, cap_outlier_threshold | Unusual is not malicious. |
| DET-002 | Near-identical sessions from several source IPs (CLUSTER) | detection | covered | cross-host similarity above the cluster threshold, from enough source IPs, with key signals and no near-exact baseline match | - | cluster_threshold, cluster_min_hosts, cluster_max_nn | Consistent with automation, sanctioned or not. |
| NOV-001 | Source IP with too little history | signal | covered | `new_host` | - | min_history | Novelty is not judged below min_history earlier sessions. |
| NOV-002 | Service never permitted for this source IP | signal | covered | `novel_service` | management_service_access | - | New admin ports feed new management-service access; database ports count as admin ports; routine for new applications. |
| NOV-003 | Internal peer never used by this source IP | signal | covered | `novel_internal_peer` | - | - | - |
| NOV-004 | First contact with an internal subnet | signal | covered | `novel_internal_subnet` | - | - | - |
| NOV-005 | External peer no baseline source used | signal | partly | `rare_external_peer` | command_and_control | rare_peer_max_sources | Adds a point to command-and-control when the beacon destination is one. CDNs rotate addresses; needs at least 3 flows or more than 1 MB. |
| NOV-090 | Activity at an unusual hour | signal | not covered | - | - | - | No time-of-day token in the fingerprint. |
| PACE-001 | Machine-speed internal fan-out | signal | covered | `machine_speed_fanout` | - | burst_window, burst_distinct | Execution evidence (likely scripted), not an attack-type pattern. |
| PACE-002 | Metronomic periodic connections | signal | partly | `periodic_beacon` | command_and_control | beacon_min_flows, beacon_max_cv | Permitted, at least 6 flows at least 5 s apart with a timing CV of at most 0.10, inside the analysed window, to an external destination; jittered or slow beacons are missed. An internal beacon is execution evidence only. |
| PACE-003 | Repeated blocked attempts | signal | covered | `persistent_retry` | - | retry_min_flows | - |
| STR-001 | Horizontal sweep | signal | covered | `horizontal_sweep` | horizontal_scanning | sweep_hosts | Web, DNS and NTP are exempt. |
| STR-002 | Vertical scan | signal | covered | `vertical_scan` | vertical_scanning | vscan_ports | - |
| STR-003 | Broad discovery | signal | covered | `broad_discovery` | broad_discovery | broad_hosts, broad_services | - |
| STR-004 | Permitted admin-port fan-out | signal | partly | `lateral_admin_fanout` | lateral_movement | lateral_hosts | A permitted flow is not a logon. |
| STR-005 | Blocked admin-port attempts | signal | covered | `blocked_admin_fanout` | restricted_service_targeting | lateral_hosts | "Blocked" depends on the data source (policy denies, ip-conn, UTM blocks). |
| STR-006 | Repeated permitted connections to authentication ports | signal | partly | `auth_service_repeat` | authentication_abuse | auth_repeat_flows | The logon outcome is not visible. |
| STR-007 | High blocked share | signal | covered | `high_deny_ratio` | - | deny_ratio | - |
| STR-008 | Lopsided outbound transfer | signal | partly | `large_upload` | exfiltration | upload_bytes, upload_ratio | Bytes only, inside the analysed window. |
| INT-001 | Contact with an address on the built-in list | intel | partly | threat-intel match | listed_contact | - | 209 low-confidence addresses; never flags; at most suspected. |
| INT-002 | Contact with an address on your list | intel | covered | threat-intel match | listed_contact | - | Never flags. |
| INT-003 | Contact with an address in a Splunk lookup | intel | not covered | - | - | - | Planned for 0.5.2: a Splunk lookup source (CSV, KV store or the Enterprise Security ip_intel preset). Not in 0.5.0 or 0.5.1. |
| GAP-001 | Logon success or failure | gap | not covered | - | - | - | Traffic logs show permitted or blocked connections, not logons. |
| GAP-002 | Payloads, exploits, URLs, HTTP status | gap | not covered | - | - | - | Needs IPS, web filter or application logs. |
| GAP-003 | DNS names, tunnelling, generated domains | gap | not covered | - | - | - | Traffic logs carry no query names. |
| GAP-004 | User, device and process behind an address | gap | not covered | - | - | - | An address is not a person or device; the user field is parsed but not used. |
| GAP-005 | Host-level stages (privilege change, persistence, kill chain) | gap | not covered | - | - | - | Not in traffic logs. |
| GAP-006 | Contents of a transfer | gap | not covered | - | - | - | Traffic logs carry byte counts only. |
| GAP-007 | Traffic that does not cross the firewall | gap | not covered | - | - | - | Same-segment traffic is never logged. |
| GAP-008 | Application identity beyond the port | gap | not covered | - | - | - | FortiGate application fields are not read. |
| GAP-009 | Activity after the analysed window | gap | partly | flows after the analysed window (a feature) | - | window | Counted, not scored. |
| GAP-010 | Unrecognised actions, duplicate records, whether denies are logged, connection outcome, device/VDOM scope | gap | not checked | - | - | - | FortiPrint could see these but does not check them; every assessment says so. |
| GAP-011 | TLS fingerprints (JA3/JA4) | gap | not covered | - | - | - | Not in traffic logs. |

14 covered, 7 partly, 11 not covered, 1 not checked.

Not visible in traffic logs, by pattern:

- horizontal_scanning: GAP-007
- vertical_scanning: GAP-007
- broad_discovery: GAP-007
- lateral_movement: GAP-001, GAP-004
- restricted_service_targeting: GAP-010
- management_service_access: GAP-001, GAP-008
- authentication_abuse: GAP-001
- command_and_control: GAP-002, GAP-003, GAP-011
- exfiltration: GAP-006
- listed_contact: GAP-003, GAP-004

Routine patterns (shown, never leading a view): management_service_access.
