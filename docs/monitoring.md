# Services, metrics and thresholds

[← README](../README.md) · [Installation](installation.md) · [Authentication](authentication.md) · [Development](development.md)

## Deployment and feature support

One host represents one FortiWeb management address. The agent uses only the
HTTPS Monitor API. Each collection produces one snapshot. The standalone
FortiWeb-VM 7.6.8 test covered one policy and three backend servers.
**FortiWeb HA** checks synchronization separately from the reported HA mode.

## Host labels

Host label discovery supplies `cmk/vendor=fortinet` and `fortinet/product=fortiweb`.
Recognized fields also supply `fortinet/model` (for example `FWB-VM`),
`fortinet/deployment` (`virtual` or `hardware`), `fortinet/version` (for example
`7.6.8`) and `fortinet/ha_mode` (`standalone`, `active-passive` or `active-active`).
Unrecognized values are omitted from host labels.

## Monitoring scope and services

Paths in the table are relative to `/api/v2.0/`. The **FortiWeb API** service
reports the outcome of the requests.

| FortiWeb service | Monitor API path | Evaluation |
| --- | --- | --- |
| FortiWeb System Summary | system/status.systemstatus and system/status.hastatus | Hostname, platform model, HA mode and operation mode with local and available HA peer serials in the summary and details |
| FortiWeb System Version | system/status.systemstatus | Version with full firmware build in details |
| FortiWeb Uptime | system/status.systemstatus | Running time and the `uptime` metric in seconds |
| FortiWeb License VM | system/status.systemstatus | VM license validity |
| FortiWeb Resources | system/status.systemresource | WARN at 80%, CRIT at 90% |
| FortiWeb Storage, FortiWeb Sessions | system/status.systemresource | Log disk and database availability, sessions and new connections per second |
| FortiWeb HA | system/status.hastatus | Configuration sync, standalone is OK |
| FortiWeb Interface &lt;name&gt; | system/network.interface, system/status.systemoperation | Link, speed, duplex, alias, IP, MAC and port counters |
| FortiWeb Policy &lt;name&gt; | policy/policystatus and cmdb/server-policy/policy | Status, deployment mode, virtual server, server pool or HTTP content routing rules, sessions, connection rate, RTT and application response time |
| FortiWeb Backend &lt;policy&gt; / &lt;pool&gt; | policy/policystatus.detail | One service per policy and pool with all endpoints, health checks, sessions and timing |
| FortiWeb Certificate &lt;name&gt; | system/certificate.local | Referenced local certificates, status and remaining lifetime in UTC |
| FortiWeb License FortiGuard &lt;name&gt; | system/config.fortiguard | Validity, expiry and remaining days |
| FortiWeb Signatures | system/config.fortiguard | Engine and database versions and last update when available |
| FortiWeb FortiGuard Update | system/config.fortiguard | Current update status and scheduling |
| FortiWeb License FortiAnalyzer Cloud, FortiWeb License Advanced Bot Protection | system/config.fortiguard | Subscription status and remaining days |

The agent uses HTTPS GET requests only. It matches the network records in
`system/status.systemoperation` to configured ports by interface name.
Discovery selects enabled ports with an active link. A monitored port that
goes down is critical. Missing counters leave the link check available.

### FortiWeb Signatures

Run discovery after upgrading. Accept **FortiWeb Signatures**, review its details
and remove the vanished per-signature services. The summary shows the number
of components and up to three affected names per severity. Details list every
reported version, last update and state. Licenses remain separate.

The service measures age in UTC calendar days. It cannot verify whether a
newer release exists upstream. Configure **Signature age** in the existing
**FortiWeb utilization and expiration** rule. The defaults are WARN at 7 days
and CRIT at 14 days. One critical component makes the whole service critical.
Missing, invalid, future or placeholder update dates produce WARN even when
age thresholds are disabled. An unlicensed device may therefore report WARN.

The separate **FortiWeb FortiGuard Update** service reports scheduling and
update status. Failed updates report CRIT. Engine dates fall back to the
component update date when a separate engine timestamp is absent.

**FortiWeb License FortiGuard Web Security** and other subscriptions retain their
validity, expiry and remaining days in UTC calendar days. FortiGuard expiry
applies to each subscription individually and does not establish the FortiCare
support contract end date.

## Rules and defaults

Use **FortiWeb utilization and expiration** with an item condition to change levels.
Lifetime defaults are WARN below 30 days and CRIT below 14 days. Expired objects
are always critical. Invalid subscriptions without a real expiry date are skipped
during discovery. Existing services continue to evaluate disabled objects.

With runtime health checks enabled, server status 1 means Up and 0 means Down.
For a runtime value of `disable`, the agent checks `cmdb/server-policy/server-pool`
and the pool's `pserver-list` by address and port. The plugin treats a configured
inherited or explicit probe with `disable` as failed, even with status 1.
This interpretation is based on lab observations. A confirmed empty probe
produces WARN. Missing configuration or an unknown runtime flag produces UNKNOWN.

A down server or failed probe produces WARN if another server in the same
policy and pool is Up with runtime health checks enabled. Otherwise the failure
produces CRIT. Disabled or unknown checks never count as proof of availability.

The summary lists each address and port with its health check. For one member,
the summary includes all readings. For multiple members, the details show individual
readings. The pool graphs use total sessions and the maximum server RTT and
application response time. Each aggregate is omitted if any member lacks a valid
reading for that metric.

## Metric units

`FortiWeb Resources` reports `fortiweb_cpu_percent`, `fortiweb_disk_percent` and
`fortiweb_memory_percent`. Each reading uses the configured utilization thresholds.
Missing or invalid readings report UNKNOWN while valid metrics remain available.

If separate resource services already exist, run service discovery, add `FortiWeb Resources` and
remove the vanished `CPU utilization`, `Memory usage` and `Disk usage` services.
Review rules targeting those service names and activate changes. The combined
service starts new time series.
`fortiweb_days` reports remaining lifetime in days and `uptime` reports seconds.
Backend summaries and details display server RTT and application response time in milliseconds.
The display assumes milliseconds because the API schema does not specify units. Metric values remain unchanged.

Two samples are needed after discovery or a counter reset. Each direction uses
eight times the byte difference divided by elapsed seconds. Utilization is the
directional bit rate divided by the reported link speed, expressed as a percentage.
Packet rates use the RX and TX counters. Error rates require separate error
counters, which the tested VM did not provide.

## Graphs

| Services | Graphs |
| --- | --- |
| FortiWeb Interface &lt;name&gt; | Inbound and outbound bit/s, utilization, packets/s and errors/s when available |
| FortiWeb Resources | Combined and individual CPU, memory and disk graphs from 0 to 100% with a CPU bar in the service overview |
| FortiWeb Uptime | Checkmk's built-in uptime metric in seconds |
| FortiWeb Sessions, FortiWeb Policy | Active sessions and new connections per second in separate graphs |
| FortiWeb Policy, FortiWeb Backend | Round-trip time and application response time in separate graphs |
| FortiWeb Backend &lt;policy&gt; / &lt;pool&gt; | Active sessions |
| FortiWeb Certificate, FortiWeb License FortiGuard | Remaining lifetime in days |

The RTT graph includes the client line when the policy reports it. Backend
services only need server RTT. Timing graphs use the original API values. Text fields such as firmware version have no performance graph.

## Perf-O-Meters

Service views include Perf-O-Meters for CPU, memory, disk, remaining lifetime, sessions, response times and interface traffic.
Checkmk selects a matching display from the metrics reported by each service.
The focus range controls the scale and does not change alert thresholds.
Traffic displays show incoming traffic on the left and outgoing traffic on the right.
The stacked resource display places CPU above memory. Individual resource metrics also have single bars.

## Troubleshooting

If discovery returns no services, check the [connection and credentials](authentication.md#troubleshooting).
A failed system status request stops collection. **FortiWeb API** reports
other failed requests as WARN. Unknown states and missing objects produce UNKNOWN.

If a port shows link status without traffic, check that `system/status.systemoperation`
returns `rx_bytes` and `tx_bytes` for that interface. Allow two polling intervals
after discovery or a counter reset. Utilization also requires a reported link speed.
