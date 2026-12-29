# Installation and configuration

[← README](../README.md) · [Authentication](authentication.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Requirements

Use Checkmk 2.4 or 2.5 with HTTPS access to the FortiWeb management address. Prepare a [read-only monitoring account](authentication.md#required-account-and-permissions) in the root domain.

## Install the package

Run `python3 -B build_mkp.py` in the project root. Upload and enable `check_fortiweb-1.0.1.mkp` under **Setup → Maintenance → Extension packages**.

## Configure the host and rule

Create a host for the FortiWeb management address and enable configured API integrations. In Setup, find the **FortiWeb** special agent and restrict the rule to that host. Enter the administrator name and select the stored password.

## Connection settings

The agent uses HTTPS port 443 and a timeout of 10 seconds per request by default. The management certificate must match the address Checkmk uses.

## Discover and check services

Activate changes, run service discovery, accept the desired services and activate changes again. Check **FortiWeb API** for failed queries. Interface rates appear after two samples.

## Existing rules and services

Backend services now use **FortiWeb Backend &lt;policy&gt; / &lt;pool&gt;**.
After discovery, add the pool services and verify their member lists before
removing the vanished per-address services. Update rules that match the old
names. The new pool services start new time series.

Run service discovery after upgrading. Accept the renamed **FortiWeb Uptime**, **FortiWeb Sessions**, **FortiWeb Interface**, **FortiWeb Certificate** and **FortiWeb License** services. Renamed services may start new time series. Review item conditions against the [full service names](monitoring.md#monitoring-scope-and-services). Check for API errors before removing vanished services. Repeat discovery after changes to policies, servers or certificates.

## TLS certificate verification

The `tls` rule defaults to **Verify certificate** (`verify`). Select
**Skip certificate verification** (`skip`) only on a trusted test network.
