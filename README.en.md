# blanc-xkeen

[Русский](README.md) · **English** · [User and operator guide](docs/guide.en.md) · [Release v1.5.0](https://github.com/myvlink/blanc-xkeen/releases/tag/v1.5.0)

A local HTTPS dashboard for Keenetic routers running Entware, XKeen and Xray. Import a BlancVPN subscription, compare connection times and exit IPs, then confirm the location you want. Installing the package or refreshing the list keeps your current VPN location.

The package targets **KeeneticOS**. It relies on the router’s local RCI service for network settings and on `ndmc` for provider policies. Entware alone does not provide these interfaces on other platforms.

## One-command installation

Run the following as root in the **Entware SSH shell on your router**. You need working XKeen and Xray installations, `curl`, `ca-bundle` and a [compatible configuration](#compatibility). Back up your settings first. This command downloads and runs the installer for this release.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/install.sh) && sh -c "$installer"
```

**Check compatibility without installing** by running this command instead.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/install.sh) && sh -c "$installer" install.sh --check
```

The installer reads `opkg print-architecture`, downloads one matching IPK and verifies its SHA-256 digest before running it. Open the `url` printed by the installer, typically `https://<home-IP>:9443`. The check uses temporary files on `/opt` and cleans them up. It checks the package and home network. Verify firewall protection and VPN connectivity separately. [Manual downloads and checksums](https://github.com/myvlink/blanc-xkeen/releases/tag/v1.5.0) are also available.

## First login

From your home network, open the URL and [verify the self-signed certificate](docs/guide.en.md#first-login). To see the detected settings again, run `/opt/sbin/blanc-xkeen detect` on the router.

This command displays the **dashboard password** on screen. Keep it private.

```sh
cat /opt/etc/blanc-xkeen/password
```

The interface is in Russian. Click **Войти** (Sign in). The subscription form opens automatically on first use. To replace an existing list, click **Подписка** (Subscription). Paste a personal HTTPS subscription link, Base64 or a list of VLESS links and click **Загрузить локации** (Load locations). Choose **Проверить все** (Check all) and sort by **Задержка ↑** (Lowest latency first). [See the control reference](docs/guide.en.md#dashboard-controls).

![Dashboard with a sample list of locations and Berlin selected](docs/panel.png)

*Demo data. The package contains no VPN subscription, account credentials or connection keys.*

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
