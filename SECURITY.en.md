# Security

[Русский](SECURITY.md) · [English guide](docs/guide.en.md)

`blanc-xkeen` runs as root on the Entware installation. A user signed into the dashboard can change the Xray outbound, restart XKeen and manage network protection. Install the script and IPK only from a release you trust or build them yourself.

## Protect the installation

- Keep the dashboard on a trusted home network. Never expose port 9443 to the internet. A private subnet alone does not establish trust in every connected device.
- Before entering the password, verify the SHA-256 fingerprint over an independently trusted SSH connection. Repeat this after certificate renewal. Avoid disabling TLS verification for other sites.
- Protect the storage device, backups and `/opt/etc/blanc-xkeen`. Files in that directory may contain a readable dashboard password, TLS private key, personal subscription URL, VLESS settings and backups of the outbound configuration. File permissions do not encrypt the storage device.
- Import only trusted subscriptions. The router fetches an HTTPS subscription from its provider. During a location check, Cloudflare Trace receives an HTTPS request from the tested VPN exit. Measurements are kept in the panel's memory.
- Use **Сеть роутера** (Router network) → **Проверить статус** (Check status) to review the Home bridge, policy and provider IDs. Recheck the confirmation after a stale-tab warning. Never transfer `guard.enabled` or `boot.enabled` to another router. Boot protection modifies persistent KeeneticOS settings. Ensure you can manage the router locally, even if Entware fails to start.
- Protection applies to clients assigned to the verified policy on the supported segment. Direct exceptions, other policies, the router's own requests and mobile data may use other routes. Previously established or accelerated sessions may persist.

## Report a problem

For a general issue, include the router model, Entware architecture, versions of this package, XKeen and Xray, a sequence of steps and a redacted error message. Replace real addresses and identifiers with documentation examples.

Never publish passwords, personal subscription links, UUIDs, private keys, complete router configurations, browser network archives or screenshots with personal data. For a security report, use **Security → Report a vulnerability** if available. Otherwise ask the maintainer for a private contact channel without posting sensitive technical details publicly.

[Password rotation](docs/guide.en.md#upgrades-password-and-removal) · [Emergency recovery](docs/guide.en.md#recovery)
