# Authentication and API access

[← README](../README.md) · [Installation](installation.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Required account and permissions

Use a dedicated read-only administrator in the root domain. Grant access to system status, HA, interfaces, certificates, FortiGuard, policies and backend health.

## Authentication methods

Save the administrator password in the Checkmk password store. Enter the user name and select the stored password in the **FortiWeb** special-agent rule.

## Connection and authentication

The agent resolves the password reference at runtime and sends Base64-encoded JSON containing `username`, `password` and `vdom` in the `Authorization` header. The domain is `root`. HTTPS protects these credentials in transit. Certificate verification is enabled by default. The agent rejects redirects.

## API endpoints

The agent sends GET requests under `/api/v2.0/`. The [service table](monitoring.md#monitoring-scope-and-services) lists the endpoints. Each enabled policy adds one `policy/policystatus.detail` request with the policy name in `policy_name`.

## Error handling and credential protection

If the system status request fails, collection stops. **FortiWeb API** reports other failed queries while the remaining services continue to receive data. For manual tests, pass the password from a secret manager through `--password-stdin`. Remove device and backend identifiers before sharing output.

## Troubleshooting

Check the stored password, account permissions, management address and HTTPS port. Make sure the site trusts the issuing CA and the certificate covers the host address. For a partial failure, check access to the endpoint listed by **FortiWeb API**.

Grant read access to `cmdb/server-policy/policy`. For HTTP Content Routing, the agent also reads `cmdb/server-policy/policy/http-content-routing-list?mkey=<policy>` per enabled routing policy. Failed requests appear in FortiWeb API. Policy statistics remain available.
