# blanc-xkeen user and operator guide

[Руководство на русском](guide.md) · [English quick start](../README.en.md) · [Security](../SECURITY.en.md) · [v1.6.0 downloads](https://github.com/myvlink/blanc-xkeen/releases/tag/v1.6.0)

**blanc-xkeen 1.6.0-1** adds a local HTTPS dashboard to a Keenetic router that already runs Entware, XKeen and Xray. It manages one VLESS outbound, a subscription catalog, on-demand route measurements and two optional protection settings. The dashboard is in Russian. This guide pairs its labels with English instructions.

[Installation](#installation) · [Network detection](#network-detection) · [First login](#first-login) · [Password](#upgrades-password-and-removal) · [Updates](#dashboard-updates) · [Update recovery](#dashboard-update-recovery) · [Controls](#dashboard-controls) · [Measurements](#measurements) · [Protection](#protection) · [Recovery](#recovery) · [Building](#build-from-source)

## Before you start

1. Back up the Keenetic configuration, the contents of `/opt/etc/xray/configs` and your XKeen settings. Keep a way to reach the router locally if internet access stops.
2. Open an **Entware SSH shell** as root. The commands in this guide run there unless a section explicitly says to use your computer. The KeeneticOS command console uses different commands.
3. Check the installed software, space and architecture.

```sh
opkg print-architecture
opkg list-installed ca-bundle
test -s /opt/etc/ssl/cert.pem && echo "CA bundle present"
test -x /opt/etc/init.d/S05xkeen && echo "XKeen present"
/opt/sbin/xray version
df -h /opt /tmp
free
```

Check that Xray already works. The file `/opt/etc/xray/configs/04_outbounds.json` must contain exactly one active outbound tagged `vless-reality` with protocol `vless`. The panel keeps this tag for other supported transports so your routing rules continue to refer to the same outbound. A location change replaces the entire managed object, including any manual fields inside it. Other outbounds and routing files stay in place.

| Function | Requirements |
| --- | --- |
| Dashboard | One unambiguous private IPv4 Home bridge, local KeeneticOS RCI, `/opt/sbin/ip`, BusyBox utilities, writable Entware storage and TCP port 9443 available on first install. |
| Installer | Entware `opkg`, `curl`, `ca-bundle`, `tar` with `-O`, `sha256sum`, `awk`, `df`, `mktemp` and enough free space on `/opt`. |
| Profile measurements | A regular executable `/opt/sbin/xray` on the same filesystem as `/opt/etc/blanc-xkeen`, hard-link support, Unix sockets in `/tmp` and enough memory for another Xray process. |
| Firewall status | `/opt/sbin/iptables` and `/opt/sbin/ip6tables` with `-w`. An unverified protection state can block switching or restoring. |
| Kill Switch | A unique XKeen policy, `ipset`, kernel support for `connmark` and `set`, and both restore tools with `--test --noflush`. |
| Boot protection | Compatible KeeneticOS `ndmc`, one explicit provider in the policy, a supported routing layout and PPE for both IP families. See [Protection](#protection). |

Physical testing covered **read-only network detection on the Keenetic Ultra KN-1811**. Tests in a Linux VM used simulated KeeneticOS data for ARM64, MIPS and MIPSel, with CPU emulation for both MIPS targets. Check kernel and firmware support on your own model.

## Installation

### Quick install

Use the same Entware command for a fresh **v1.6.0** installation or a one-time upgrade from v1.5.0 or earlier. There is no dashboard update button in v1.5.0. Before upgrading, wait for ongoing operations to finish and store the old IPK and a copy of `/opt/etc/blanc-xkeen` securely. Leave the existing package installed. The upgrade keeps your login, subscription, outbound backup, key and protection settings. The dashboard restarts.

Both commands below fetch `install.sh` from GitHub over HTTPS and run it as root only after a successful download. To [verify the signed manifest before execution](#inspect-the-installer-or-install-an-ipk-manually), download the release files on your computer first. For installation, run this line.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/install.sh) && sh -c "$installer"
```

For a compatibility check **without installation**, use this line instead.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/install.sh) && sh -c "$installer" install.sh --check
```

The script reads `opkg print-architecture`. It ignores architecture-independent entries such as `all` and checks that a Keenetic-specific `_kn` entry agrees with the base architecture. A missing base, unsupported target or conflicting entries stop the installation. Do not force a package for another architecture.

| Entware base | CPU | Download selected by the script |
| --- | --- | --- |
| `aarch64-3.10` | ARM64 | [ARM64 IPK](https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/blanc-xkeen_1.6.0-1_aarch64-3.10.ipk) |
| `mips-3.4` | MIPS, big-endian, soft float | [MIPS IPK](https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/blanc-xkeen_1.6.0-1_mips-3.4.ipk) |
| `mipsel-3.4` | MIPS, little-endian, soft float | [MIPSel IPK](https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/blanc-xkeen_1.6.0-1_mipsel-3.4.ipk) |

The script downloads only the matching package to a private temporary directory. After checking its SHA-256 against the digest embedded in the script, it extracts the CLI and runs `detect`. A home network error stops installation. A policy or provider warning may still allow the dashboard to start. Read the result before enabling protection.

The `--check` path does not call `opkg install`, start the service or change the firewall. The regular path calls `opkg install` and checks the installed version. A cleanup warning can occur after a successful install. Check the installed version and service before trying again.

After installation, look for version `1.6.0-1` and the address in the `url` field. On a new installation the installer shows a command to retrieve the one-time code. It prints neither the code nor the password. An existing installation keeps the same dashboard password. [Continue to first login](#first-login).

A successful `--check` verifies package selection and the home network. You still need to verify Xray startup, firewall support and actual VPN connectivity separately.

### Inspect the installer or install an IPK manually

On a **trusted computer with OpenSSL 3**, download [SHA256SUMS](https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/SHA256SUMS), [SHA256SUMS.sig](https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/SHA256SUMS.sig) and the release file you plan to use. Obtain [release.pub](../release.pub) from a trusted copy of the project. In the directory containing the files, calculate the SHA-256 digest of the public key file in PEM format.

```sh
openssl dgst -sha256 release.pub
```

The expected SHA-256 of `release.pub` is `1baf6d69de196551ee9b962ee1a341d5e38b02fa8e25bb34b991994636a16800`. Confirm it with an independently trusted source or a previously saved copy. If an attacker replaces both a key and its fingerprint at the same source, comparing the two cannot detect the substitution. Once you have a match, verify the Ed25519 signature of the exact bytes of `SHA256SUMS`, keeping line endings intact.

```sh
openssl pkeyutl -verify -rawin -pubin -inkey release.pub \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
```

Continue only if verification succeeds. The signed list covers three IPKs and [install.sh](https://github.com/myvlink/blanc-xkeen/releases/download/v1.6.0/install.sh). If you want to run the installer, compare its SHA-256 digest with the signed value.

```sh
openssl dgst -sha256 install.sh
awk '$2 == "install.sh" {print $1}' SHA256SUMS
```

Stop if the entry is missing, duplicated or different. After verification, transfer the inspected script to a private directory on the router and run `sh ./install.sh --check` or `sh ./install.sh` there. The script still fetches its IPK from GitHub.

For an offline install, use the table above and transfer the matching IPK and the verified `SHA256SUMS` over a trusted connection to a private directory on the router. The following example is for **ARM64 only**. Substitute the filename matching your base architecture. Run it in the directory containing the package and the manifest. Require one entry with the exact filename and a matching digest before installation.

```sh
file=blanc-xkeen_1.6.0-1_aarch64-3.10.ipk
sha256sum "$file"
awk -v name="$file" '$2 == name {print $1}' SHA256SUMS
```

After confirming the match and the prerequisites, install the file you selected.

```sh
opkg install "./$file"
opkg list-installed blanc-xkeen
/opt/etc/init.d/S96blanc-xkeen status
/opt/sbin/blanc-xkeen detect
```

Check for `blanc-xkeen - 1.6.0-1` and a running service. Manual installation bypasses the script's preflight. Verify the network before relying on the dashboard. First installation keeps the current Xray configuration and leaves both protection switches off.

## Network detection

After signing in, find **Сеть роутера** (Router network) below the protection switches. Click **Проверить статус** (Check status) to read the current network and verify both protection layers. Compare the Home address, prefix, bridge, policy, connection mark, routing tables, provider and Entware architecture with your router settings. The panel displays the hexadecimal mark with a `0x` prefix.

A change to the detected network, protection state or active Xray outbound invalidates a previous confirmation in an open tab. Check the refreshed values before confirming again. For boot protection, always verify the exact provider interface shown in the dialog.

Read the same network profile with this command in Entware.

```sh
/opt/sbin/blanc-xkeen detect
```

An example with **synthetic** values follows. Your actual numbers and interface IDs may differ.

```json
{
  "arch": "aarch64-3.10",
  "address": "10.13.6.9",
  "prefix": 23,
  "bridge": "br3",
  "url": "https://10.13.6.9:9443",
  "policy": "Policy7",
  "policyName": "Xkeen",
  "mark": "1a2b",
  "table4": 4103,
  "table6": 7103,
  "wan": "PPPoE2"
}
```

| Field | Interpretation |
| --- | --- |
| `arch` | ABI of the selected Entware build. The installer chooses it from the local package manager. |
| `address`, `prefix`, `bridge`, `url` | Home IPv4 address, network prefix length, Linux bridge and the exact HTTPS URL. The service restricts access to that subnet and validates Host and Origin. |
| `policy`, `policyName` | The KeeneticOS policy ID and matching name for the primary XKeen policy. |
| `mark`, `table4`, `table6` | Hexadecimal connection mark and the routing table numbers reported by the router. The numbers can differ between IPv4 and IPv6. |
| `wan` | The provider interface ID from the policy, confirmed against the router's interface list. It is not necessarily the Linux device name. |
| `error` | The dashboard cannot safely select a Home address. No wildcard listener is opened. |
| `policyError` / `wanError` | The affected policy or provider could not be confirmed. A successful LAN check alone does not certify firewall protection. |

The detector matches one private, non-global `Home` bridge to a local Linux address and mask. The subnet must fit within an RFC 1918 range. Overlapping segments and ambiguous addresses cause an error. If the LAN is still starting, the service retries. If the address, prefix or bridge changes after startup, the open panel blocks changes. After an intentional Home change, wait for any operation to finish, run `/opt/etc/init.d/S96blanc-xkeen restart`, run `detect` again and open the displayed address. A new IP requires [certificate verification](#first-login).

On a first manual IPK install, the service creates a private state directory while it waits for Home. It creates the one-time code and certificate once it can bind to the Home address.

The detector reads a simple literal `name_policy` setting at the start of `S05xkeen` without executing the script. If no setting is present, the default name is `Xkeen`. A calculated name or ambiguous assignment can prevent detection. The primary policy must match a unique description with a valid, unique mark and routing tables.

Boot protection also checks for the literal assignments `table_id=111` and `table_mark=0x111` in the initial settings block of `S05xkeen`. If you set `name_policy`, use a simple literal such as `name_policy="Xkeen"` in that block. Calculated values or duplicate assignments are unsupported. Avoid changing any of these three settings with `read`, `unset` or a `for` loop. These examples describe a compatible setup. Review your configuration before editing any startup script. The mark `0x111` is reserved for UDP interception and must not be assigned to any policy.

For boot protection the policy must name one explicit provider. An existing `no permit global` line still identifies the configured channel while it is blocked. Multiple permitted providers, additional policy directives or a conflicting default provider can prevent verification. Keep the feature off until the reported topology is correct.

| Unverified setting | Available actions |
| --- | --- |
| Home | Read status, search, sort or stop a running measurement. During temporary RCI unavailability, you can explicitly remove the panel's own regular filters if boot protection is off. |
| XKeen policy | Kill Switch activation is unavailable. With a verified Home and protection off, the catalog and location selection remain available. |
| Provider | A confirmed policy still supports the regular Kill Switch. Boot protection changes are unavailable. |
| Either enabled layer of protection | Switching location, applying new parameters and restoring a backup are blocked. Verify the saved association before attempting repair. |

## First login

Use a device in the Home network. Open the full `url` from `detect`, including `https://` and port 9443. Do not forward this port to the internet.

On a **trusted Mac or Linux computer**, replace the example address with the detected one. Add the appropriate SSH port if your Entware server has a nonstandard port. Verify the SSH host key before relying on this connection.

```sh
router=10.13.6.9
ssh "root@$router" 'cat /opt/etc/blanc-xkeen/cert.pem' |
  openssl x509 -noout -fingerprint -sha256
```

Compare the **entire** SHA-256 fingerprint with the browser's certificate details before making an exception for this dashboard. The certificate is self-signed and lasts 800 days including a one-day allowance for clock differences. At service start, a changed address, an incompatible certificate or 30 days or less of validity remaining can cause renewal. Check the new fingerprint on each device. Avoid changing global TLS verification settings.

Never enter a code or password over HTTP. There is one dashboard password with no username. KeeneticOS, Entware SSH and VPN credentials are separate and stay unchanged.

### Fresh installation

1. Wait for [**Создайте пароль панели** (Create a dashboard password)](setup.png). In a trusted Entware SSH session, run the command below. **Скопировать команду** (Copy command) copies just the command. If the browser blocks clipboard access, select the command manually. Keep your terminal screen private.

   ```sh
   cat /opt/etc/blanc-xkeen/setup-code
   ```

2. Paste the output into **Одноразовый код** (One-time code). It remains valid across restarts until you set a password. It can only be used for setup. There is no default password.
3. Fill in **Новый пароль** (New password) and **Повторите новый пароль** (Repeat new password). Choose a password of 15–128 Unicode characters (code points) that differs from the code. Case and spaces at either end count. Control characters and whitespace-only passwords are rejected. Save your password in a password manager.
4. Click **Создать пароль** (Create password). **Пароль создан. Войдите в панель с новым паролем.** confirms setup. The code is now invalid. On **Вход в панель** (Sign in to the dashboard), enter your new password under **Пароль панели** (Dashboard password) and click **Войти** (Sign in). If the response was lost, reload and try signing in with the new password.

### After an upgrade

With existing credentials you go straight to **Вход в панель** (Sign in). Use your previous password, including a password generated by v1.5.0. No setup code is needed. If you have forgotten the password, follow [SSH access recovery](#recover-dashboard-access-over-ssh).

After five failures from one IP within a minute, wait a minute. This limit is shared by sign-in, setup code and current password checks. Sessions last up to 12 hours. **Выйти** (Sign out) ends the current session. Dashboard restarts and successful password changes end all sessions.

## Dashboard updates

This feature is available from v1.6.0 onward. Older versions need a [one-time SSH upgrade](#quick-install). No subscription is required. **Обновить** (Refresh) in the locations list fetches the saved subscription. **Вернуть из копии** (Restore from backup) applies to the Xray outbound.

1. Sign in and find **Версия панели** (Dashboard version) below **Сеть роутера** (Router network). It shows `1.6.0-1` for v1.6.0. If measurements are running, click **Остановить** (Stop) or wait for completion. Finish other operations and check that the Home network is verified.
2. Click **Проверить обновления** (Check for updates). Only this action asks GitHub for the latest stable release of [myvlink/blanc-xkeen](https://github.com/myvlink/blanc-xkeen/releases). There are no background checks or automatic installs. If the release is the same or older, **Установлена последняя версия.** means you are up to date.
3. When a verified release is available, click **Установить …** (Install …) with its version number. In **Обновить панель?** (Update the dashboard?), review the current and target versions. **Отмена** (Cancel) closes the dialog without installing. Confirm with **Установить** (Install). The offer expires ten minutes after the check.
4. Wait for the dashboard to restart. Changes are temporarily unavailable. Keep power and storage connected and avoid running `opkg` in parallel. Closing the tab or signing out does not cancel an accepted install.
5. Sign in with the same password. Check **Панель обновлена до …** (Dashboard updated to …) and match the running version to the chosen target. Check your previous location and click **Проверить статус** (Check status) to review both protection layers. If the outcome is unclear, [inspect it over SSH](#dashboard-update-recovery).

The offer expires sooner if anyone clicks **Проверить обновления** (Check for updates) again, imports or refreshes a subscription, or starts location measurements in any tab. Changes to the active Xray outbound, the availability of its backup, network status or protection status also invalidate the offer. Changing the password ends all sessions but does not by itself invalidate the offer.

### Checks and backups

The dashboard checks the Entware architecture, installed package version and `ca-bundle`. For a newer stable `vX.Y.Z` tag, it requires exactly one matching IPK, verifies the Ed25519 signature of `SHA256SUMS` and compares the IPK digest with GitHub metadata. Drafts and prereleases are excluded. No package download occurs before confirmation. [What GitHub can see](../SECURITY.en.md#update-trust-and-privacy).

After confirmation, the installer downloads one IPK and checks its size, SHA-256, contents and executable architecture. It rechecks free space on `/opt`, the Home network and the installed version. A failure before `opkg install` leaves the current service running. A GitHub outage does not prevent local dashboard use.

Before replacing the package, the dashboard saves a local `rollback.ipk` and a `state` directory under `/opt/var/blanc-xkeen-update/backup`. The state copy includes login data, TLS key and certificate, plus the subscription, protection markers and `04_outbounds-*.bak` files when present. These are **private files** for this router only. The next install may replace the backup. Keep a separate, protected settings backup. Make your own backup before installing from SSH.

Only `blanc-xkeen` is upgraded. The subscription, password, working Xray configuration, provider selection and protection settings stay in place. The installer leaves XKeen running and does not upgrade firmware or other packages. On startup the dashboard rechecks enabled protection. In-memory measurements and sessions are cleared. Success requires the correct `opkg` version, a running service and a successful local HTTPS check.

## Dashboard controls

| Russian label | Action |
| --- | --- |
| **Создать пароль** | Create the initial password with a one-time code from SSH. |
| **Войти** / **Выйти** | Sign in / sign out. |
| **Сменить пароль** / **Сохранить пароль** | Change the dashboard password / save it and end all sessions. |
| **Версия панели** / **Проверить обновления** | Running dashboard version / check GitHub for a newer stable release. |
| **Установить …** / **Установить** | Review the proposed version / confirm the dashboard update. |
| **Проверить состояние** | Read local update status again after a timeout. |
| **Сеть роутера** / **Проверить статус** | Router network / check the detected settings and protection status again. |
| **Home · мост** / **Политика** / **Метка** | Home IPv4 address, prefix and Linux bridge / policy name and ID / hexadecimal connection mark. |
| **Таблицы IPv4 / IPv6** / **Провайдер** / **Entware** | IPv4 and IPv6 routing tables / provider interface / installed build architecture. |
| **Текущая локация** | Current location in the saved Xray configuration. This label alone does not establish connectivity. |
| **Подписка** / **Загрузить локации** | Enter a subscription / load the catalog. A new catalog replaces the previous one. |
| **Обновить** | Refresh the saved HTTPS subscription manually. Paste text imports again to replace them. |
| **Страна, город или IP** | Search by location name, observed exit country, country code or IP. |
| **Проверить все** / **Остановить** | Run the shared route check / stop it while retaining completed results. |
| **Как в подписке** | Restore the original subscription order. |
| **Задержка ↑** / **Задержка ↓** | Sort by measured time, fastest or slowest first. Missing results stay at the end. |
| **Выбрать** / **Переключить** | Select the suggested profile / confirm the change. |
| **Применить новые параметры** | Apply refreshed settings for the recognized location. |
| **Вернуть из копии** | Restore the previous outbound when the matching backup is available. |
| **Защита при загрузке** | Boot protection in KeeneticOS. |
| **Включить** / **Отключить** | Enable / disable the protection layer named in the dialog. |
| **Отключить при загрузке** | Remove the boot restriction while keeping the regular Kill Switch enabled. |
| **Не подтверждена** / **Нужна политика XKeen** | Boot protection is unverified / a matching policy is needed to enable the regular Kill Switch. |
| **Восстановить** | Read the dialog carefully. In the protection section this repairs protection. In the backup dialog it restores the previous outbound. |

### Import and refresh

Paste the personal HTTPS subscription URL from your provider. The public generator page `xkeen.blancvpn.tools/#config` is not a subscription. You may also paste Base64 or VLESS links, one per line. The importer accepts up to 2 MiB and 2048 entries. VLESS transports include TCP, WebSocket with TLS, gRPC and XHTTP, subject to profile checks. An unsupported entry has a reason and cannot be selected.

Refreshing does not replace the working VPN settings automatically. The panel first looks for matching endpoint and account settings. When the same subscription rotates connection parameters, the panel may still recognize a unique location by its normalized name, account, transport and security mode. If **Применить новые параметры** appears, the catalog measurements describe the new profile while the router still uses the old one. **Сервер вне списка** means no reliable match was found. Confirm the desired location manually.

### Switch and undo

Select a location, review the confirmation and click **Переключить**. A change can interrupt all devices using XKeen. The panel tests a temporary configuration with Xray, backs up the previous file, replaces the managed outbound, restarts XKeen and checks the new process. If launch fails, it attempts a rollback when safe. Allow about 80 seconds before checking again. Avoid concurrent edits to Xray or the router.

**Вернуть из копии** undoes the most recent applicable change. The copy is tied to the exact current file. Manual edits can invalidate this association. A backup is not a history of all server choices.

## Measurements

**Проверить все** covers the whole catalog even when search is active. The router starts a separate temporary Xray and performs one HTTPS request per supported profile to `https://cp.cloudflare.com/cdn-cgi/trace`. The working Xray configuration does not change. Up to four requests run concurrently, with groups of up to 64 profiles. One job is shared across sessions. Signing out or closing a tab does not stop it. Stop the check or wait for it to finish before changing protection, the subscription, the active location or the password, or checking for and installing dashboard updates.

The elapsed time includes connection setup and TLS through receipt of the response headers. DNS preparation for a VPN server has a separate three-second timeout. The test Xray has up to five seconds to start for each group. Each HTTPS request has up to six seconds. A time in milliseconds does not measure throughput or ICMP latency.

**Выход** shows the public address and country seen by Cloudflare for that request. A verified HTTP response, including a 403 challenge, can still provide a latency measurement. The IP and country are read only from a suitable HTTP 200 response. No challenge needs to be solved. IP geolocation, load balancing, direct routes and protocols can cause different sites to report different exits.

| Status | Meaning |
| --- | --- |
| **Нет ответа** | No usable HTTPS result. Check DNS, time, reachability of the VPN entry and availability of the test destination. |
| **IP выхода не определён** | A response arrived, but the exit IP could not be established. |
| **Не поддерживается** | Unsupported parameters or no suitable public address for measurement. |
| **Ошибка проверки** | The test process or profile validation failed. Check Xray, memory and available space. |

Completed measurements stay in memory until another check, a successful catalog replacement or a panel restart. The panel never switches automatically to the fastest server.

## Protection

Both layers are optional. Verify the client assignments in the Keenetic web interface before enabling either. Check the device's current MAC address and home segment. Other policies, another Wi-Fi network, cellular data, the router's own traffic and existing accelerated connections do not necessarily follow these rules.

### Kill Switch

This layer takes effect after Entware starts. It installs matching IPv4 and IPv6 filters at the start of the forwarding path for the detected Home bridge and the connection mark of the selected XKeen policy. It preserves local access and the supported IP exceptions. Xray must be running for domain-based routing decisions. If an application explicitly uses a direct exception, the destination can see the ISP address.

1. Review the detected policy and bridge. Enable **Kill Switch** and click **Включить** (Enable).
2. Wait for **Включён · IPv4 и IPv6** (Enabled for IPv4 and IPv6).
3. Reconnect applications and test a new VPN connection and a known direct site from an assigned device. Existing FastNAT sessions may survive the change.

The firewall reuses XKeen's IP sets. A destination in `geo_exclude` is allowed unless it also belongs to `geo_override`. Source or destination in `user_exclude` and destinations in `ext_exclude` have separate exceptions. IPv6 uses the names ending in `6`. Sets may be empty until XKeen repopulates them.

### Boot protection

**Защита при загрузке** changes persistent KeeneticOS settings. Enable it only after the regular Kill Switch is healthy, the detected interface and policy are correct, other pending settings have been saved or discarded deliberately, and you have an independent way to manage the router locally. Do not edit Keenetic settings in another tab during this operation.

The panel changes the provider permission in the selected policy and verifies the resulting rules and routes for IPv4 and IPv6. It checks for a blocking rule after the policy table lookup. It compares the running and startup configurations before saving. It refuses an unsupported layout or unrelated unsaved changes. A successful status reads **Включена · KeeneticOS**.

With boot protection active, policy tables may contain only directly connected networks and hosts. The panel checks each prefix or peer address and device against `proto kernel` routes in the `main` table. Routes through a gateway, networks broader than `/8` and split default routes are unsupported. The Hotspot jump must precede `BLANC_DIRECT` rules for both IPv4 and IPv6.

Once KeeneticOS has applied this restriction, clients assigned to that policy can lose normal internet access if Entware cannot start. The control panel and Entware SSH also depend on the storage device. No guarantee is made for the interval before the firmware applies the policy and marks.

The supported setup uses packet-mark changes for permitted IP exceptions, preserves the connection mark and uses PPE for new original-direction connections. Direct exceptions can use the router's main route. Boot protection requires the supported XKeen TPROXY setup and an available local fallback path for UDP. The local fallback rule uses priority 110 and table `43111` to deliver marked packets from the detected bridge to `lo`. If the normal local route is unavailable on disable, the fallback may remain until a reboot.

### Status and repair

Check the current state in the Entware shell.

```sh
/opt/sbin/blanc-xkeen detect
/opt/sbin/blanc-xkeen guard status
```

| JSON key | Meaning |
| --- | --- |
| `enabled` | Saved intent to run the regular Kill Switch. |
| `active` | Both firewall families passed the current check. Read any error too. |
| `bootEnabled` | The panel manages a boot-time restriction. |
| `bootActive` | The saved restriction and expected runtime components were confirmed. |
| `error`, `bootError` | The specific check that failed. |

Optional boot fields may be absent when boot protection is off. A status showing active filters and an unconfirmed boot restriction calls for separate checks. A healthy status does not test the remote VPN node.

The panel saves the Home address and prefix, bridge, policy identity, tables and mark in `/opt/etc/blanc-xkeen/guard.enabled`. The file `/opt/etc/blanc-xkeen/boot.enabled` records the same policy identity and its specific WAN. Upgrades check old markers for compatibility. Never transfer markers to another router or edit them by hand.

The init script `/opt/etc/init.d/S04blanc-guard` attempts to restore existing protection before XKeen starts. The panel startup script and netfilter hook retry this check. Once the panel binds to the Home address, it makes one more attempt to restore previously enabled protection. If the attempt fails, the dashboard remains available for diagnostics. If RCI is temporarily unavailable, only previously verified regular filters can be restored from sufficient saved and current local information. A marker containing only an old connection mark is insufficient. An error remains until full verification succeeds.

After changing the address on the same bridge and policy, restart the panel, inspect the detected settings and explicitly confirm **Восстановить** (Repair) or use `guard on`. For a planned change of bridge, policy, routing tables or managed WAN, first disable the affected protection on the original configuration. Verify and enable it again after the change. For unexpected changes, identify the cause and restore the original association first.

To reapply previously enabled runtime rules, first make sure the intended network is still selected. If the original provider was manually permitted or the startup configuration is temporarily unavailable, `guard ensure` can restore the regular filters and still report a boot protection error. It can change the firewall but leaves provider permissions unchanged.

```sh
/opt/sbin/blanc-xkeen guard ensure
/opt/sbin/blanc-xkeen guard status
```

Use `guard on` for intentional activation. Use `guard boot-on` only if you have verified the boot prerequisites. A change to the bridge, policy or provider can invalidate a saved association. Inspect both the current network and the policy settings before attempting repair. Never edit the marker files by hand or flush entire tables.

## Recovery

Keep the computer connected to the home network. If the panel is unreachable, check the router's own local web interface first. Verify the storage device, then inspect Entware without stopping the firewall.

```sh
date
df -h /opt /tmp
free
opkg list-installed blanc-xkeen
/opt/etc/init.d/S96blanc-xkeen status
/opt/bin/pidof xray
/opt/sbin/blanc-xkeen detect
/opt/sbin/blanc-xkeen guard status
```

If the service is stopped, resolve the reported network or storage issue and start it with `/opt/etc/init.d/S96blanc-xkeen start`. The process may still be waiting for Home to become available. A panel restart clears sessions and measurements. It does not restart the working Xray. A graceful stop can take more than two minutes during a change. Do not kill it during rollback.

If Xray has not started, check the configuration before trying another switch. Errors can include sensitive data.

```sh
XRAY_LOCATION_ASSET=/opt/etc/xray/dat /opt/sbin/xray run -test -confdir /opt/etc/xray/configs
```

If the old outbound was restored but the process is absent, confirm the configuration, protection and completion of any pending operation, then use `/opt/etc/init.d/S05xkeen start` to start XKeen. Check the PID and the protection state again.

### Emergency disable

**Disabling protection can expose the ISP address.** Stop sensitive applications first. Use only the steps you actually need. The first step restores the provider permission in KeeneticOS while leaving the ordinary Kill Switch in place.

```sh
/opt/sbin/blanc-xkeen guard boot-off
/opt/sbin/blanc-xkeen guard status
```

Only if a complete disable is intended and boot protection is already off, run the second step.

```sh
/opt/sbin/blanc-xkeen guard off
/opt/sbin/blanc-xkeen guard status
```

After both steps, `enabled` and `active` should be false with no errors. Stop if ownership or the saved state cannot be verified. Do not remove the package forcibly.

If Entware is unavailable and ordinary internet access is essential, use the **Keenetic web interface** from your LAN. Restore the original provider connection for the affected policy only and save the change. This lifts the boot restriction. After storage recovery, run `detect` and `guard status`. When the same policy already permits the original WAN in both running and startup configurations, `guard boot-off` checks ownership and cleans up the remaining boot rules without rewriting that permission. The regular Kill Switch stays enabled. To restore the restriction instead, verify the channel and explicitly run `guard boot-on`. Resolve any differences between the running and startup configurations before continuing.

## Dashboard update recovery

**If the connection drops**, wait. The browser reads the installation status from the router. After four minutes, **Проверить состояние** (Check installation status) retries only that local read. This timeout does not stop the installer. A service restart requires another login. Neither a disconnect nor a returning login screen proves the update succeeded.

**Diagnose first.** Before another install, service stop or rollback, make sure the installer and `opkg` have finished. Use `ps` over Entware SSH to inspect running processes. If you see `blanc-xkeen update-worker` or an active `opkg` operation, or are unsure, wait for completion. Do not kill the processes. Then run the following checks.

```sh
/opt/bin/opkg list-installed blanc-xkeen
/opt/etc/init.d/S96blanc-xkeen status
cat /opt/var/blanc-xkeen-update/status.json
/opt/sbin/blanc-xkeen detect
```

Compare the installed version to `target` in `status.json`. The `result` field records `installing`, `updated` or `failed`. An interruption can leave `installing` on disk. The file may be absent before the first dashboard install attempt. Open the detected `url` over HTTPS, verify the certificate and check the version after signing in. If the intended version works, no rollback is needed. If startup failed, check the network, storage and access files. Once resolved, start a stopped service with `/opt/etc/init.d/S96blanc-xkeen start`.

### Return to a compatible version

**There is no automatic rollback.** If you need to return to a compatible previous version (v1.6.0 or newer), preserve current state and check the backup's origin. The router builds `/opt/var/blanc-xkeen-update/backup/rollback.ipk` from local files before replacement. It carries no release signature. Use only an intact copy from this router. A power loss during backup replacement may leave the older copy in `/opt/var/blanc-xkeen-update/previous`. Preserve it until you establish the version and file integrity. Never install an unknown package.

Only for a trusted `backup/rollback.ipk`, run the following in Entware. Leave the existing package installed.

```sh
/opt/bin/opkg --force-downgrade install /opt/var/blanc-xkeen-update/backup/rollback.ipk
```

After successful completion, check the version, service, address and both protection layers.

```sh
/opt/bin/opkg list-installed blanc-xkeen
/opt/etc/init.d/S96blanc-xkeen status
/opt/sbin/blanc-xkeen detect
/opt/sbin/blanc-xkeen guard status
```

Open the dashboard and check sign-in, subscription and current location. Installing `rollback.ipk` replaces the program. It does not automatically copy `backup/state` back. To recover a lost file, stop the service, verify the paths and restore only the required regular file to `/opt/etc/blanc-xkeen` with root ownership and mode `0600`. Restore the key and certificate together. Restoring `password` can reactivate an older credential. Avoid overwriting changed protection markers or subscriptions. Start the service and check again.

### Return to v1.5.0

Versions before v1.6.0 cannot read the owner-created password verifier. To return to v1.5.0 you need a trusted saved IPK of that version for your architecture. Privately back up all settings, including `password`. If you set your own password, follow **step 1 only** of [SSH access recovery](#recover-dashboard-access-over-ssh). Wait for `OK` and leave the service stopped until the older package is installed. If you still use the password generated by v1.5.0, leave the credential file in place.

In the directory containing the trusted older IPK, set `legacy_ipk` to its exact filename. For ARM64 only, the example is `legacy_ipk=blanc-xkeen_1.5.0-1_aarch64-3.10.ipk`.

```sh
/opt/bin/opkg --force-downgrade install "./${legacy_ipk:?}"
```

Check the installed version and service again. Only after confirming v1.5.0 and only if you moved the credentials aside, read the newly generated password with `cat /opt/etc/blanc-xkeen/password` in a trusted, private Entware SSH session. Skip this step for normal upgrades and v1.6.0 recovery.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No setup code | Make sure installation finished, Home is ready and the setup form has appeared. `--check` does not create a code. The sign-in screen means a password already exists. |
| Expired offer | Wait for other operations to finish. Check for updates again and review both versions. |
| GitHub unavailable or rate-limited | Check time, DNS, `ca-bundle` and HTTPS access to `api.github.com`, `github.com` and `release-assets.githubusercontent.com` from the router. For a rate limit, try again later. Keep TLS verification enabled. |
| Signature, package or version unverified | Stop. Check `opkg list-installed blanc-xkeen`, `opkg print-architecture` and that the files belong to one stable release. Never force an unverified package. |
| **Каталог настроек занят другой операцией.** (Settings directory busy) | The dashboard timed out waiting to back up the settings. Package installation did not start. Wait for other operations to finish, click **Проверить обновления** (Check for updates) again, review both versions and confirm the install. |
| Storage or backup error | Check `df -h /opt`, storage health, ownership and permissions. Links, unsafe files, more than 64 directory entries or more than 16 MiB of state to copy will block the backup. Preserve private copies first. |
| No URL or Home error | Check RCI availability, the private Home bridge, the local IPv4 address, mask and overlapping networks. The panel waits for a safe bind address. |
| No matching architecture | Read `opkg print-architecture`. Do not infer endianness from the model name or force an incompatible IPK. |
| Checksum mismatch | Stop. Get a fresh installer and package from the same release. Keep TLS verification enabled. |
| Safari shows “Client sent an HTTP request to an HTTPS server” | Open the exact HTTPS URL. If Safari switches to HTTP again, check the time, TLS certificate, fingerprint and local certificate trust. Never enter a code or password over HTTP. |
| Policy or WAN warning | Check the primary `name_policy` value, duplicate labels or marks, multiple providers, conflicting default routes and the policy's saved permissions. |
| **Конфигурация недоступна** | Confirm that `04_outbounds.json` has exactly one supported VLESS outbound. |
| Import failed | Check the personal URL, subscription validity, router DNS, date and `/opt/etc/ssl/cert.pem`. A failed refresh preserves the previous catalog. |
| Busy or stale tab | Wait for the running operation, reopen the panel and inspect current state before retrying. |
| One direct site fails | Check the device policy, DNS, every redirect, the relevant IP sets and the first matching Xray rule. |
| Exit addresses differ | Compare new connections to the same destination over the same IP family. Check direct rules, client proxies, mobile fallback and the time of the previous measurement. |

## Upgrades, password and removal

Use the [dashboard update controls](#dashboard-updates) from v1.6.0 onward. Older installations use the [one-time SSH upgrade](#quick-install). Keep backups of your previous package and private settings on encrypted storage. A change of address or certificate may require new trust verification.

### Change the password

1. Sign in with your current password. Wait for measurements, updates and other dashboard operations to finish. No internet connection is required for the change.
2. Click **Сменить пароль** (Change password) at the top of the dashboard. On narrow screens, look for the key icon next to **Выйти** (Sign out).
3. Enter **Текущий пароль** (Current password), **Новый пароль** (New password) and **Повторите новый пароль** (Repeat new password). The [setup rules](#fresh-installation) apply. Choose a password different from the current one. Before submitting, use **Отмена** (Cancel) or Esc to close the dialog without changes.
4. Click **Сохранить пароль** (Save password). **Пароль изменён. Все сеансы завершены. Войдите с новым паролем.** confirms the change and ends all sessions. Sign in again on each device. If the response was lost, reload and try signing in with the new password before attempting another change.

Once you choose a password, `/opt/etc/blanc-xkeen/password` holds a salted verifier. You cannot sign in with it or read your password from it. A password generated by an older version stays readable on disk until changed. Keep all credential files and their backups private.

### Recover dashboard access over SSH

If you forgot the password, use a trusted Entware SSH session as root. Make sure package installation and dashboard operations have finished. Back up `/opt/etc/blanc-xkeen` privately. Confirm root ownership, directory mode `0700` and file mode `0600`. Investigate damaged files or links first.

**Step 1.** Stop the dashboard and move the credential file to `password.previous`. This also sets aside any leftover setup code. Existing copies are preserved.

```sh
(
    set -eu
    umask 077
    state=/opt/etc/blanc-xkeen
    [ ! -L "$state" ]
    cd "$state"
    [ -f password ]
    [ ! -L password ]
    [ ! -e password.previous ]
    [ ! -L password.previous ]
    [ ! -L setup-code ]
    [ ! -e setup-code.previous ]
    [ ! -L setup-code.previous ]
    /opt/etc/init.d/S96blanc-xkeen stop
    if [ -e setup-code ]; then
        [ -f setup-code ]
        mv setup-code setup-code.previous
    fi
    mv password password.previous
    echo OK
)
```

Proceed only if the block prints `OK`. If it fails, check the cause and service status. Do not overwrite previous copies. If the dashboard stopped, resolve the error or return the original files to their vacant locations before starting it.

**Step 2.** To reset access on v1.6.0 or later, start the dashboard.

```sh
/opt/etc/init.d/S96blanc-xkeen start
```

Wait for Home, get a fresh code with `cat /opt/etc/blanc-xkeen/setup-code` and complete [first-time setup](#fresh-installation). Only after a successful login, remove any unneeded `password.previous` and `setup-code.previous` from the private directory. If the code was exposed **before** setup and `password` is absent, stop the service, move only `setup-code` to a private location under an unused name and start the service to generate a new code.

### Removal

To uninstall, turn off boot protection and then the regular Kill Switch. Verify the status before removal. Once the checks are clean, run the following in Entware.

```sh
opkg remove blanc-xkeen
```

Uninstalling removes the service, its init scripts and the netfilter hook. The current Xray outbound remains. `/opt/etc/blanc-xkeen` can retain credentials, the TLS key and certificate, subscription and `04_outbounds-*.bak` copies. `/opt/var/blanc-xkeen-update` can retain installation status and a private recovery copy. A reinstall that finds `password` keeps your old access.

Only after removal and completion of all update processes, review both directories with `ls -la`. If you no longer need those copies, `rm -ri /opt/etc/blanc-xkeen` and `rm -ri /opt/var/blanc-xkeen-update` request confirmation before deletion. You will lose the ability to restore from those copies. Never attach them to a public issue.

## Build from source

Use Go 1.26.12, Python 3.8 or later, Node.js with `node --test` and OpenSSL 3 for signature tests. Run the following commands from the repository root on a development machine. The scripts use the local Go toolchain.

```sh
go test -count=1 -race ./...
go vet ./...
node --check web/app.js
node --test panel_ui.test.cjs
python3 -m unittest discover -s packaging -v
./build.sh
(cd dist && shasum -a 256 -c SHA256SUMS)
```

The build produces three static Linux packages, the release-specific installer and `SHA256SUMS` in `dist/`. Keep the installer and packages from the same build together. The automated test suite uses fixtures and temporary directories. Test on a compatible router before relying on a new hardware combination.

### Release signing for maintainers

Set `VERSION` to the Entware version `X.Y.Z-N`. For this release `1.6.0-1` maps to tag `v1.6.0`. Increase `X.Y.Z` and publish a new stable `vX.Y.Z` tag for the next dashboard update. Changing only the packaging revision from `-1` to `-2` under the same tag will not trigger an update offer.

After building on the release machine with OpenSSL 3, set `RELEASE_KEY` to the path of the existing Ed25519 private key matching `release.pub`. Keep it outside the repository and `dist/`. Never publish it or transfer it to a router. Installed dashboards trust the embedded public key. Do not generate a replacement pair for routine updates.

```sh
./packaging/sign.sh "$RELEASE_KEY"
openssl pkeyutl -verify -rawin -pubin -inkey release.pub \
  -in dist/SHA256SUMS -sigfile dist/SHA256SUMS.sig
```

The script signs the exact bytes of `dist/SHA256SUMS` and verifies the signature before saving it. Rebuilding removes the old signature. Publish only the four files in the current manifest (three IPKs and `install.sh`), `SHA256SUMS` and the 64-byte binary `SHA256SUMS.sig`. The router needs no extra OpenSSL installation to verify dashboard updates.

[Quick start](../README.en.md) · [Руководство](guide.md) · [Security](../SECURITY.en.md) · [MIT](../LICENSE) · [Go license notice](GO-NOTICE.txt)
