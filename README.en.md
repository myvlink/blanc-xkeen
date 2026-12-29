# blanc-xkeen

[Русский](README.md) · **English** · [English guide](docs/guide.en.md) · [Руководство](docs/guide.md) · [Release v1.6.0](https://github.com/myvlink/blanc-xkeen/releases/tag/v1.6.0)

A local HTTPS dashboard for Keenetic routers running Entware, XKeen and Xray. Import a BlancVPN subscription, compare connection times and exit IPs, then confirm the location you want. Installing the package or refreshing the list keeps your current VPN location.

The package targets **KeeneticOS**. It relies on the router’s local RCI service for network settings and on `ndmc` for provider policies. Entware alone does not provide these interfaces on other platforms.

## One-command installation

Run the following as root in the **Entware SSH shell on your router**. You need working XKeen and Xray installations, `curl`, `ca-bundle` and a [compatible configuration](#compatibility). Back up your settings first. This command downloads the v1.6.0 installer over HTTPS and runs it.

**Upgrading from v1.5.0 or earlier?** Wait for any dashboard operations to finish, then use the same command once. Leave the existing package in place. The dashboard restarts with your current password and settings.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/install.sh) && sh -c "$installer"
```

**Check compatibility without installing** by running this command instead.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/install.sh) && sh -c "$installer" install.sh --check
```

The installer reads `opkg print-architecture`, downloads one matching IPK and verifies its SHA-256 against the digest in the script. Both commands run downloaded code and check your home network. The `--check` option cleans up its temporary files on `/opt` without installing. Check firewall protection and VPN connectivity separately. To [verify the signature before running any code](docs/guide.en.md#inspect-the-installer-or-install-an-ipk-manually), download the [release files](https://github.com/myvlink/blanc-xkeen/releases/tag/v1.6.0) on your computer.

## First login

On your home network, open the `url` printed by the installer, typically `https://<home-IP>:9443`. Run `/opt/sbin/blanc-xkeen detect` in Entware to see it again. [Verify the certificate fingerprint](docs/guide.en.md#first-login) before entering any credentials. The interface is in Russian.

**On a new installation**, the [**Создайте пароль панели** (Create dashboard password) screen](docs/setup.png) opens. Read the one-time code in a trusted Entware SSH session. Keep your screen private.

```sh
cat /opt/etc/blanc-xkeen/setup-code
```

Paste the result into **Одноразовый код** (One-time code), enter a password of 15–128 characters twice and click **Создать пароль** (Create password). Leading and trailing spaces count. Then enter your new password and click **Войти** (Sign in).

**After an upgrade**, sign in with your existing dashboard password. Use **Сменить пароль** (Change password), the key icon at the top, to change it. [Password changes and recovery](docs/guide.en.md#upgrades-password-and-removal).

The subscription form opens automatically on first use. Paste a personal HTTPS subscription link, Base64 or a list of VLESS links and click **Загрузить локации** (Load locations). To replace an existing list, open **Подписка** (Subscription). Choose **Проверить все** (Check all) and sort by **Задержка ↑** (Lowest latency first). [See the control reference](docs/guide.en.md#dashboard-controls).

![Dashboard with a sample list of locations](docs/panel.png)

*Demo data. The package contains no VPN subscription, account credentials or connection keys.*

## Dashboard updates

Starting with v1.6.0, **Версия панели** (Dashboard version) below **Сеть роутера** (Router network) shows the running version, `1.6.0-1` for this release. Click **Проверить обновления** (Check for updates). There are no background checks. If a newer signed stable release is available, click **Установить …** (Install …), review both versions and confirm with **Установить** (Install). The dashboard makes a local backup before replacing the package. Sign in again after the restart to check the result. **Обновить** (Refresh) in the locations section only refreshes the subscription.

[Checks and backups](docs/guide.en.md#dashboard-updates) · [Recovery after an interrupted update](docs/guide.en.md#dashboard-update-recovery)

## Compatibility

| Component | Requirement |
| --- | --- |
| Entware | `aarch64-3.10`, `mips-3.4` or `mipsel-3.4`. The installer selects the build automatically. |
| Home network | One private IPv4 `Home` bridge confirmed by both KeeneticOS and Linux. TCP port 9443 must be available on first install. |
| XKeen and Xray | `/opt/etc/init.d/S05xkeen`, `/opt/sbin/xray` and exactly one active `vless` outbound tagged `vless-reality` in `/opt/etc/xray/configs/04_outbounds.json`. |
| Firewall | Status checks require `iptables` and `ip6tables` with `-w` support. Additional protection requirements are in the [guide](docs/guide.en.md). |
| Location tests | Enough memory for a second Xray process, hard links on `/opt` and Unix sockets in `/tmp`. |

Read-only network detection was verified on a physical **Keenetic Ultra KN-1811**. The ARM64, MIPS and MIPSel builds were exercised in a Linux VM with simulated KeeneticOS data, using CPU emulation for both MIPS targets. Individual models and firmware versions may differ.

## Before enabling protection

> [!WARNING]
> The service runs as root. Keep TCP port 9443 private. Switching location restarts XKeen for all clients of the affected policy.

Both protection layers are off on first install. In **Сеть роутера** (Router network), click **Проверить статус** (Check status). Check the Home address, prefix, bridge, XKeen policy name and ID, connection mark, IPv4 and IPv6 routing tables and provider interface. Changes invalidate confirmations in older tabs. [How to read the results](docs/guide.en.md#network-detection).

**Защита при загрузке** (Boot protection) changes the saved KeeneticOS configuration. It requires compatible routing rules and PPE support. If the storage device fails, clients assigned to that policy may lose internet access. Sites reached through `direct` exceptions can see your ISP address.

[Recovery](docs/guide.en.md#recovery) · [Security](SECURITY.en.md) · [Build from source](docs/guide.en.md#build-from-source) · [MIT](LICENSE) · [Go notice](docs/GO-NOTICE.txt)

This is an independent community project. BlancVPN, Keenetic, XKeen and Xray are named to describe compatibility.
