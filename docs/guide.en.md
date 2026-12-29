# blanc-xkeen user and operator guide

[Руководство на русском](guide.md) · [English quick start](../README.en.md) · [Security](../SECURITY.en.md) · [v1.5.0 downloads](https://github.com/myvlink/blanc-xkeen/releases/tag/v1.5.0)

**blanc-xkeen 1.5.0-1** adds a local HTTPS dashboard to a Keenetic router that already runs Entware, XKeen and Xray. It manages one VLESS outbound, a subscription catalog, on-demand route measurements and two optional protection settings. The dashboard is in Russian. This guide pairs its labels with English instructions.

[Installation](#installation) · [Network detection](#network-detection) · [First login](#first-login) · [Controls](#dashboard-controls) · [Measurements](#measurements) · [Protection](#protection) · [Recovery](#recovery) · [Building](#build-from-source)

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

Run this line in the Entware shell. It fetches the script for this release over HTTPS. The shell runs it only if the entire download succeeds.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/install.sh) && sh -c "$installer"
```

For a compatibility check **without installation**, use this line instead.

```sh
installer=$(curl -q -fsSL --proto '=https' --cacert /opt/etc/ssl/cert.pem https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/install.sh) && sh -c "$installer" install.sh --check
```

The script reads `opkg print-architecture`. It ignores architecture-independent entries such as `all` and checks that a Keenetic-specific `_kn` entry agrees with the base architecture. A missing base, unsupported target or conflicting entries stop the installation. Do not force a package for another architecture.

| Entware base | CPU | Download selected by the script |
| --- | --- | --- |
| `aarch64-3.10` | ARM64 | [ARM64 IPK](https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/blanc-xkeen_1.5.0-1_aarch64-3.10.ipk) |
| `mips-3.4` | MIPS, big-endian, soft float | [MIPS IPK](https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/blanc-xkeen_1.5.0-1_mips-3.4.ipk) |
| `mipsel-3.4` | MIPS, little-endian, soft float | [MIPSel IPK](https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/blanc-xkeen_1.5.0-1_mipsel-3.4.ipk) |

The script downloads only the matching package to a private temporary directory. After checking its SHA-256 against the digest embedded in the script, it extracts the CLI and runs `detect`. A home network error stops installation. A policy or provider warning may still allow the dashboard to start. Read the result before enabling protection.

The `--check` path does not call `opkg install`, start the service or change the firewall. The regular path calls `opkg install` and checks the installed version. A cleanup warning can occur after a successful install. Check the installed version and service before trying again.

After successful installation, the script points you to the `url` field and shows a separate command for reading the password privately. The installer does not print the password. A successful `--check` verifies package selection and the home network. You still need to verify Xray startup, firewall support and actual VPN connectivity separately.

### Inspect the installer or install an IPK manually

If you prefer to review the script first, download [install.sh](https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/install.sh) and [SHA256SUMS](https://github.com/myvlink/blanc-xkeen/releases/download/v1.5.0/SHA256SUMS). Compare the installer digest with the published release and inspect the script before running it. The manifest covers three IPKs and the script. To check just one file, match its exact name.

```sh
sha256sum install.sh
awk '$2 == "install.sh" {print $1}' SHA256SUMS
```

For an offline install, use the table above and transfer the matching IPK to a private directory on the router. The following example is for **ARM64 only**. Substitute the filename matching your base architecture. Run it in the directory containing the package and the manifest. The two digests must match before installation.

```sh
file=blanc-xkeen_1.5.0-1_aarch64-3.10.ipk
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

Manual installation bypasses the script's preflight. Verify the network before relying on the dashboard. First installation keeps the current Xray configuration and leaves both protection switches off.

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

On a first manual IPK install, the service creates a private state directory while it waits for Home. It creates the password and certificate once it can bind to the Home address.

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

In **Entware**, read the dashboard password in private. The following command prints it to the screen.

```sh
cat /opt/etc/blanc-xkeen/password
```

Use the dashboard password, which is separate from the router administrator and SSH credentials. Click **Войти**. After five incorrect attempts from an IP, wait a minute. Sessions last up to 12 hours and are cleared by a panel restart.

## Dashboard controls

| Russian label | Action |
| --- | --- |
| **Войти** / **Выйти** | Sign in / sign out. |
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

**Проверить все** covers the whole catalog even when search is active. The router starts a separate temporary Xray and performs one HTTPS request per supported profile to `https://cp.cloudflare.com/cdn-cgi/trace`. The working Xray configuration does not change. Up to four requests run concurrently, with groups of up to 64 profiles. One job is shared across sessions. Signing out or closing a tab does not stop it. Stop the check or wait for it to finish before changing protection, the subscription or the active location.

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

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No URL or Home error | Check RCI availability, the private Home bridge, the local IPv4 address, mask and overlapping networks. The panel waits for a safe bind address. |
| No matching architecture | Read `opkg print-architecture`. Do not infer endianness from the model name or force an incompatible IPK. |
| Checksum mismatch | Stop. Get a fresh installer and package from the same release. Keep TLS verification enabled. |
| Safari shows “Client sent an HTTP request to an HTTPS server” | Open the exact HTTPS URL. If Safari switches to HTTP again, check the time, TLS certificate, fingerprint and local certificate trust. Do not enter a password on HTTP. |
| Policy or WAN warning | Check the primary `name_policy` value, duplicate labels or marks, multiple providers, conflicting default routes and the policy's saved permissions. |
| **Конфигурация недоступна** | Confirm that `04_outbounds.json` has exactly one supported VLESS outbound. |
| Import failed | Check the personal URL, subscription validity, router DNS, date and `/opt/etc/ssl/cert.pem`. A failed refresh preserves the previous catalog. |
| Busy or stale tab | Wait for the running operation, reopen the panel and inspect current state before retrying. |
| One direct site fails | Check the device policy, DNS, every redirect, the relevant IP sets and the first matching Xray rule. |
| Exit addresses differ | Compare new connections to the same destination over the same IP family. Check direct rules, client proxies, mobile fallback and the time of the previous measurement. |

## Upgrades, password and removal

Use the regular installer to upgrade. Retain your current package and a secure backup first. The panel normally preserves its password, private key, subscription, backup and compatible same-IP certificate. Existing protection choices are rechecked. A change of address or certificate can require new trust verification.

The data directory `/opt/etc/blanc-xkeen` contains private settings. Keep backups on encrypted storage. To rotate the password, wait for operations to finish and run the complete block **in Entware**. It intentionally keeps a copy of the previous password and prints the new one.

```sh
cd /opt/etc/blanc-xkeen &&
  test ! -e password.previous &&
  /opt/etc/init.d/S96blanc-xkeen stop &&
  mv password password.previous &&
  /opt/etc/init.d/S96blanc-xkeen start &&
  /opt/etc/init.d/S96blanc-xkeen status &&
  test -s password &&
  cat password
```

If `password.previous` already exists, investigate the previous rotation before proceeding. If the new file has not appeared, wait for the login page and read the file again. After signing in successfully, remove only the old file with `rm /opt/etc/blanc-xkeen/password.previous`.

To uninstall, turn off boot protection and then the regular Kill Switch. Verify the status before removal. Once the checks are clean, run the following in Entware.

```sh
opkg remove blanc-xkeen
```

Uninstalling removes the service, its init scripts and the netfilter hook. The current Xray outbound and private panel data can remain. Keep or securely dispose of these according to your backup requirements. Never attach them to a public issue.

## Build from source

Use Go 1.26.12, Python 3.8 or later and Node.js with `node --test`. Run the following commands from the repository root on a development machine. The scripts use the local Go toolchain.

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

[Quick start](../README.en.md) · [Security](../SECURITY.en.md) · [MIT](../LICENSE) · [Go license notice](GO-NOTICE.txt)
