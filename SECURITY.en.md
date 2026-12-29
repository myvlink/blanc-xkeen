# Security

[Русский](SECURITY.md) · [Quick start](README.en.md) · [English guide](docs/guide.en.md)

`blanc-xkeen` runs as root on the Entware installation. A user signed into the dashboard can change the Xray outbound, restart XKeen, manage network protection and install signed dashboard updates. Install the script and IPK only from a release you trust or build them yourself.

## Protect the installation

- Keep the dashboard on a trusted home network. Never expose port 9443 to the internet. A private subnet alone does not establish trust in every connected device.
- Before entering a code or password, verify the SHA-256 fingerprint over an independently trusted SSH connection. Repeat this after certificate renewal. Avoid disabling TLS verification for other sites.
- A new installation requires the owner to provide a [one-time code from Entware SSH](docs/guide.en.md#first-login) and create a separate dashboard password. There is no default password. Keep the code secret until setup is complete. It becomes invalid once the password is set. KeeneticOS, SSH and VPN credentials stay unchanged.
- Use a unique password of 15–128 characters. Changes require a valid session and the current password. A successful change ends every session. After five failures from one IP within a minute, wait a minute. Sign-in, setup code and current password checks share this limit.
- The dashboard stores a PBKDF2-HMAC-SHA256 verifier with a random salt and 600,000 iterations for each new password. You cannot use the verifier to sign in. Upgrading from v1.5.0 keeps the generated password valid and readable on disk until you [change it in the dashboard](docs/guide.en.md#upgrades-password-and-removal). Older backups may still contain it.
- Protect the storage device, `/opt/etc/blanc-xkeen`, `/opt/var/blanc-xkeen-update` and all backups. They may contain login data, a TLS private key, personal subscription URL, VLESS settings and outbound backups. Keep private directories owned by root with mode `0700` and files with mode `0600`. File permissions do not encrypt the storage device.
- Import only trusted subscriptions. The router fetches an HTTPS subscription from its provider. During a location check, Cloudflare Trace receives an HTTPS request from the tested VPN exit. Measurements are kept in the panel's memory.
- Use **Сеть роутера** (Router network) → **Проверить статус** (Check status) to review the Home bridge, policy and provider IDs. Recheck the confirmation after a stale-tab warning. Never transfer `guard.enabled` or `boot.enabled` to another router. Boot protection modifies persistent KeeneticOS settings. Ensure you can manage the router locally, even if Entware fails to start.
- Protection applies to clients assigned to the verified policy on the supported segment. Direct exceptions, other policies, the router's own requests and mobile data may use other routes. Previously established or accelerated sessions may persist.

## Update trust and privacy

Both the quick install and `--check` commands download `install.sh` over HTTPS and run it as root. The installer checks the IPK against a built-in SHA-256 digest. Neither command verifies the signature of `SHA256SUMS`. For independent verification, [check the trusted public key, manifest signature and file digest](docs/guide.en.md#inspect-the-installer-or-install-an-ipk-manually) on a computer before execution.

Starting with v1.6.0, the dashboard queries the latest stable release of `myvlink/blanc-xkeen` only when a signed-in user clicks **Проверить обновления** (Check for updates). For a newer release it verifies the Ed25519 signature of `SHA256SUMS` using the embedded [public key](release.pub) and compares the matching IPK digest with GitHub's SHA-256. A separate confirmation allows one IPK download. The dashboard checks its size, SHA-256, version, architecture and contents. It does not run `install.sh`. Stop if signature verification fails. Never bypass this protection with an unverified manual install.

GitHub and its file delivery service can see the outgoing IP address, time, `blanc-xkeen` user agent and request paths. The IPK filename reveals the target version and Entware architecture when downloaded. The dashboard sends no password, setup code, session cookies, subscription, keys or router configuration to GitHub. There are no background release checks. During installation the browser polls the local dashboard for status.

The dashboard prepares a [local recovery copy](docs/guide.en.md#dashboard-update-recovery) before replacing the package. The router builds `rollback.ipk` locally. It carries no release signature. Protect it against modification and use the backup only on the original router. Rollback is manual.

## Report a problem

For a general issue, include the router model, Entware architecture, versions of this package, XKeen and Xray, a sequence of steps and a redacted error message. Replace real addresses and identifiers with documentation examples.

Never publish setup codes, passwords, verifiers, personal subscription links, UUIDs, private keys, router configurations, backups, browser network archives or screenshots with personal data. For a security report, use **Security → Report a vulnerability** if available. Otherwise ask the maintainer for a private contact channel without posting sensitive technical details publicly.

[Password rotation](docs/guide.en.md#upgrades-password-and-removal) · [Emergency recovery](docs/guide.en.md#recovery)
