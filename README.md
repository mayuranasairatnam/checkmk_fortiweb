# API-based Checkmk Plugin for FortiWeb

[<img src="docs/assets/octicons/download-16.svg" width="16" height="16" alt=""> Download MKP](https://github.com/mayuranasairatnam/checkmk_fortiweb/releases/latest) · [<img src="docs/assets/octicons/book-16.svg" width="16" height="16" alt=""> Installation](#installation)

[<img src="docs/assets/octicons/bug-16.svg" width="16" height="16" alt=""> Report a Bug](https://github.com/mayuranasairatnam/checkmk_fortiweb/issues/new?title=Bug%3A%20) · [<img src="docs/assets/octicons/light-bulb-16.svg" width="16" height="16" alt=""> Request a Feature](https://github.com/mayuranasairatnam/checkmk_fortiweb/issues/new?title=Feature%3A%20) · [<img src="docs/assets/octicons/git-pull-request-16.svg" width="16" height="16" alt=""> Contribute](CONTRIBUTING.md)

---

Author: **Mayuran Asairatnam** · Package: **check_fortiweb** · Version: **1.0.1**

Monitor FortiWeb with a native Checkmk special agent.
The agent runs on the Checkmk server and queries the FortiWeb Monitor API over HTTPS.

## Monitoring scope

| Service | Measurements and alert levels |
| --- | --- |
| FortiWeb API | WARN if an optional API request fails |
| FortiWeb System Summary | Hostname, platform model, HA mode and operation mode with local and available HA peer serials in the summary and details |
| FortiWeb System Version | Firmware version and build |
| FortiWeb HA | Configuration synchronization status |
| FortiWeb Uptime | Time since the last restart |
| FortiWeb Resources | CPU, memory and disk utilization. Default WARN at 80%, CRIT at 90% |
| FortiWeb Interface &lt;name&gt; | Link status, speed, bandwidth, packet rates and error rates |
| FortiWeb Sessions | Active sessions and new connections per second |
| FortiWeb Storage | Log disk and database availability |
| FortiWeb Policy &lt;name&gt; | Policy status, deployment mode, virtual server, routing rules or pool, sessions, connection rate and response times |
| FortiWeb Backend &lt;policy&gt; / &lt;pool&gt; | Endpoint health, sessions, server RTT and application response time. WARN for a partial outage, CRIT if all monitored servers fail |
| FortiWeb Certificate &lt;name&gt; | Remaining certificate lifetime. Default WARN below 30 days, CRIT below 14 days |
| FortiWeb License VM | VM license status |
| FortiWeb License FortiGuard &lt;name&gt; | Subscription validity and remaining lifetime. Default WARN below 30 days, CRIT below 14 days |
| FortiWeb Signatures | Engine and database versions and time since the last update. Default WARN at 7 days, CRIT at 14 days |
| FortiWeb License FortiAnalyzer Cloud | Subscription status and remaining days |
| FortiWeb License Advanced Bot Protection | Subscription status and remaining days |
| FortiWeb FortiGuard Update | Update status and schedule. CRIT if the update fails |

Checkmk discovers backends only when an enabled server policy references the pool directly or through HTTP content routing. Run service discovery again after adding a reference.

See the [monitoring reference](docs/monitoring.md) for metrics, graphs and alert behavior.

## Authentication methods

Use a dedicated administrator with read access and a password stored in Checkmk.
See [authentication](docs/authentication.md).

## Installation

1. Build the MKP with `python3 -B build_mkp.py` in the project root.
2. Upload and enable it under **Setup → Maintenance → Extension packages**.
3. Create a host for the FortiWeb management address and enable configured API integrations.
4. In **Setup**, create a **FortiWeb** rule for that host. Enter the administrator name and select the stored password.
5. Activate changes, run service discovery and accept the services. Activate changes again.

See the [installation guide](docs/installation.md) for connection settings and upgrade instructions.

## Compatibility and validation

- **Checkmk:** 2.4 and 2.5
- **Requirements:** Python 3 and HTTPS access to FortiWeb.
- **Compatibility:** FortiWeb Monitor API v2.0 with read access to the root domain.
- **Validation:** Automated offline tests cover API collection, service discovery, checks, host labels, graphs and packaging. Live API collection was verified on a standalone FortiWeb-VM 7.6.8.

## Tested environments

| Component | Tested versions |
| --- | --- |
| FortiWeb | 7.6.8 |
| Checkmk | 2.4, 2.5 |

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation](docs/installation.md) | Host and rule setup |
| [Authentication](docs/authentication.md) | API access and credentials |
| [Monitoring](docs/monitoring.md) | Services, thresholds and metrics |
| [Development](docs/development.md) | Tests, build and releases |

## Contributing and license

This project is independently developed and maintained. It is not affiliated with, sponsored by, or endorsed by the vendors of the products it integrates with.

See the [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under [GPL-2.0-or-later](LICENSE). Copyright (C) 2026 Mayuran Asairatnam.
The MKP includes the license text. Device and service subscriptions are separate.
This software is provided without warranty.

[GitHub Octicons](https://github.com/primer/octicons) are licensed under [MIT](docs/assets/octicons/LICENSE).
