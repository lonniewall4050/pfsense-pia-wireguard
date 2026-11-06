# pia-wg — PIA and AirVPN WireGuard manager for pfSense

`pia-wg.php` runs **on the pfSense firewall itself** and manages Private Internet Access (PIA)
and [AirVPN](#airvpn-tunnels) WireGuard tunnels end to end: registering keys, rebuilding tunnels when PIA drops a key or a
server goes bad, port forwarding (including qBittorrent), and building new tunnels from a few
lines of config.

It uses only what pfSense already ships with: PHP, `curl` and `wg`. No WSL, Docker, bash,
`jq` or `wg-quick` is needed.

> **Status:** written for and tested on pfSense CE 2.9.0 with the WireGuard package 0.2.x.
> PIA's WireGuard and port-forwarding APIs are unofficial and may change. The calls are based
> on PIA's own [manual-connections](https://github.com/pia-foss/manual-connections) scripts.

---

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Installation](#installation)
- [Files](#files)
- [Configuration (`pia-wg.ini`)](#configuration-pia-wgini)
- [Commands](#commands)
  - [list](#list)
  - [generate](#generate)
  - [provision](#provision)
  - [refresh](#refresh)
  - [check](#check)
  - [pf](#pf)
  - [nat](#nat)
  - [status](#status)
- [AirVPN tunnels](#airvpn-tunnels)
- [How the automation works](#how-the-automation-works)
- [Port forwarding in detail](#port-forwarding-in-detail)
- [Building a tunnel by hand](#building-a-tunnel-by-hand)
- [Notifications and logging](#notifications-and-logging)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Limitations](#limitations)

---

## What it does

| Feature | Summary |
|---|---|
| Region list | Lists PIA regions with port-forwarding support, and optionally measured latency and packet loss. |
| Config generation | Registers a key in any region and prints a ready-to-use WireGuard config. |
| Provisioning | Validates a new tunnel definition and builds the tunnel, peer, interface, gateway, group membership and NAT rules. |
| Key refresh | Registers a new key and writes it into pfSense live: keys, endpoint, interface address, gateway, routes and rules. |
| Self-healing | Every minute, refreshes any tunnel whose handshake is stale or whose gateway has stayed down or high-loss, moving it to a different server. |
| Port forwarding | Obtains and keeps alive PIA's forwarded port, writes it to a pfSense port alias, and sets qBittorrent's listening port. |
| Failover-aware forwarding | In a gateway group, qBittorrent follows the forwarded port of the highest-tier tunnel that is up. |
| NAT audit | Checks, and with `--fix` corrects, outbound NAT on tunnel interfaces: the wrong translation address and missing subnets. |
| AirVPN | Manages AirVPN tunnels alongside PIA ones: provisioning from AirVPN's config file, moving between servers in chosen cities, static forwarded ports, and mixed PIA/AirVPN gateway groups. |
| Notifications | Uses pfSense's configured notification channels (email, Pushover, Telegram, …). |

---

## Requirements

- pfSense CE 2.7 or later. Developed on 2.9.0.
- The **WireGuard** package installed.
- A PIA subscription (unlimited simultaneous connections) and/or an AirVPN subscription
  (5 simultaneous connections on a standard plan).
- Shell access to pfSense (SSH, then menu option **8 — Shell**).
- The **Cron** package, for automatic checks.
- For port forwarding: a **non-US** region that supports it (for example `ca_toronto`), and
  the qBittorrent Web UI if you want its port updated automatically.

---

## Installation

1. **Back up your configuration:** Diagnostics → Backup & Restore.
2. **Copy the files** to the firewall:

   ```sh
   mkdir -p /root/pia
   # from another machine:
   scp pia-wg.php pia-wg.ini.example admin@<pfsense>:/root/pia/
   # or directly on pfSense:
   # fetch -o /root/pia/pia-wg.php https://raw.githubusercontent.com/lonniewall4050/pfsense-pia-wireguard/main/pia-wg.php
   ```

3. **Create the credentials file.** Put the username on line 1 and the password on line 2:

   ```sh
   cat > /root/pia/credentials
   p1234567
   your-pia-password
   ```

   Press **Ctrl+D**, then:

   ```sh
   chmod 600 /root/pia/credentials
   ```

4. **Create the tunnel config:**

   ```sh
   cp /root/pia/pia-wg.ini.example /root/pia/pia-wg.ini
   ```

   Edit it with `vi` or Diagnostics → Edit File (see [Configuration](#configuration-pia-wgini)).
5. **Test:**

   ```sh
   php /root/pia/pia-wg.php list -l
   php /root/pia/pia-wg.php status
   ```

6. **Schedule it.** Under Services → Cron, add an entry:

   | Minute | Hour | Day | Month | Weekday | User | Command |
   |---|---|---|---|---|---|---|
   | `*` | `*` | `*` | `*` | `*` | `root` | `/usr/local/bin/php -q /root/pia/pia-wg.php check` |

   Running every minute keeps detection of a dead or lossy server to about 2 minutes. A run
   with nothing to do takes a fraction of a second.

> pfSense's admin shell is **tcsh**. Use `|&` rather than `2>&1` when piping errors.

---

## Files

Everything lives in `/root/pia`:

| File | Purpose |
|---|---|
| `pia-wg.php` | The script. |
| `credentials` | PIA username (line 1) and password (line 2). **Must be `chmod 600`.** |
| `pia-wg.ini` | One section per managed tunnel. |
| `*.conf` | AirVPN WireGuard configs, one per AirVPN tunnel (holds a private key: **`chmod 600`**). |
| `ca.rsa.4096.crt` | PIA's CA certificate. Downloaded automatically on first use. |
| `state.json` | Created automatically: last refresh results, current server per tunnel, forwarded ports, signatures, failover state. |
| `.pid` | Lock file while `refresh`, `check`, `pf` or `provision` runs. Stale locks are ignored automatically. |

Files in `/root` are **not** part of `config.xml`, so they are not included in pfSense or
AutoConfigBackup backups. Keep your own copy of the INI file.

---

## Configuration (`pia-wg.ini`)

One section per tunnel. The section name is the WireGuard tunnel name (`tun_wgN`).

```ini
[tun_wg1]
region    = us_atlanta
interface = opt17
gateway   = PIA_WGGW

[tun_wg2]
region       = ca_toronto
interface    = opt18
gateway      = PIA_TOR_GW
port_forward = yes
pf_group     = PIA_CA_FAILOVER
qbit_url     = http://192.168.20.20:8080
```

### Required keys

| Key | Meaning |
|---|---|
| `region` | PIA region ID, as shown by `list` (for example `ca_toronto`). For AirVPN, the cities, country codes or server names to use (see [AirVPN tunnels](#airvpn-tunnels)). |
| `interface` | pfSense interface **key** the tunnel is assigned to (`optN`, not the description). It appears in the URL `interfaces.php?if=opt18`. |
| `gateway` | Gateway name under System → Routing → Gateways. |

### Optional keys: behaviour

| Key | Default | Meaning |
|---|---|---|
| `provider` | `pia` | `pia` or `airvpn`. |
| `down_refresh` | `120` | Seconds the gateway may be **down / high-loss** before the tunnel is moved to another server. Minimum 60. *Mark Gateway as Down* is ignored. |

### AirVPN keys

| Key | Default | Meaning |
|---|---|---|
| `config` | (required for `provision`) | Path of the WireGuard `.conf` downloaded from AirVPN's Config Generator for this tunnel's device. |
| `pf_port` | (none) | The port reserved at airvpn.org/ports for this device. Required with `port_forward = yes`. |
| `entry` | detected | AirVPN entry IP (1–4) to connect to. Detected from the config's endpoint; set it only if handshakes fail. |

### Optional keys: outbound NAT

| Key | Default | Meaning |
|---|---|---|
| `nat_sources` | (none) | Comma-separated subnets whose traffic leaves through this tunnel, for example `192.168.20.0/24, 10.0.0.0/24`. `nat` and `provision` make sure each has an outbound NAT mapping. The subnet holding the `qbit_url` host is always included automatically. |

Only list subnets that are actually routed into the tunnel by your firewall rules. NAT mappings
don't allow traffic by themselves, but keeping them to the subnets that use the tunnel makes
mistakes easier to spot.

### Optional keys: port forwarding

| Key | Default | Meaning |
|---|---|---|
| `port_forward` | (off) | `yes` to obtain and keep a forwarded port. The region must support it. |
| `pf_alias` | `PIA_PF_<TUNNEL>` | Name of the pfSense **port alias** kept set to the forwarded port. Reference it in your NAT rule. |
| `pf_group` | (none) | Gateway group this tunnel belongs to. When several port-forwarding tunnels share a group, qBittorrent follows the **highest-tier one that is up**. |
| `qbit_url` | (none) | qBittorrent Web UI address, for example `http://192.168.20.20:8080`. Used to set the listening port. |
| `qbit_user` / `qbit_pass` | (none) | Web UI login. Leave blank if the Web UI whitelists pfSense's IP. If you set them, `chmod 600 pia-wg.ini`. |

### Optional keys: provisioning only

| Key | Default | Meaning |
|---|---|---|
| `descr` | gateway name minus `_GW` | Interface description for the new interface. |
| `monitor` | first unused of a built-in list | Gateway monitor IP. Must not be used by another gateway or as a DNS server. |
| `tier` | next tier in the group | Tier when adding the gateway to `pf_group` (or `group`). |
| `group` | (none) | Gateway group to join, for tunnels without port forwarding. |
| `template` | a tunnel in the same group | Existing tunnel whose outbound NAT and port-forward rules are copied. |

---

## Commands

All commands are run from the pfSense shell:

```sh
php /root/pia/pia-wg.php <command> [arguments]
```

| Command | Changes pfSense? | Takes the lock? |
|---|---|---|
| `list` | No | No |
| `generate` | No (registers a key with PIA) | No |
| `status` | No | No |
| `provision` (no `--apply`) | No | Yes |
| `provision --apply` | **Yes** | Yes |
| `refresh` | **Yes** | Yes |
| `pf` | Yes (alias, filter reload, host route) | Yes |
| `nat` (no `--fix`) | No | Yes |
| `nat --fix` | **Yes** | Yes |
| `check` | Yes, when something needs fixing | Yes |

---

### list

```sh
php pia-wg.php list [text] [-l | --latency] [--loss]
```

Lists PIA regions: ID, name, port-forwarding support, and notes (`offline`, `no-wireguard`).

`list airvpn [text] [-l] [--loss]` lists AirVPN servers instead: name, city, country, load,
users and health. The text filters the same way as an AirVPN `region`, for example
`list airvpn "New York City, Los Angeles" -l`.

| Option | Effect |
|---|---|
| `text` | Show only regions containing this text, for example `ca`, `toronto` or `us_`. `pf` shows only regions with port forwarding. |
| `-l`, `--latency` | Measure the TCP connect time to each region from pfSense over the WAN. All regions are tested in parallel (about 2 s). The list is sorted fastest first; `timeout` means no answer within 1.5 s. |
| `--loss` | Also send 10 quick pings to each region's WireGuard server and show packet loss. Implies `-l`. Combine with a filter, since it is slower. |

Examples:

```sh
php pia-wg.php list                 # everything, alphabetical
php pia-wg.php list ca -l           # Canadian regions, fastest first
php pia-wg.php list pf --loss       # port-forwarding regions with latency + loss
```

```
REGION ID          NAME          PF    LATENCY   LOSS NOTE
ca_toronto         CA Toronto    yes     31 ms     0%
ca_montreal        CA Montreal   yes     38 ms    40%
```

---

### generate

```sh
php pia-wg.php generate <region>
```

Registers a fresh key with a random WireGuard server in `<region>` and prints a WireGuard
config, plus the pfSense interface address and gateway to use. It **does not change pfSense**.
Use it to build a tunnel by hand, or to test a region.

PIA drops keys that are never used, so build the tunnel soon after generating.

---

### provision

```sh
php pia-wg.php provision <tun_wgN>            # validate and show the plan
php pia-wg.php provision <tun_wgN> --apply    # build it
```

Builds a complete, working tunnel from a new INI section.

**Validation**, which always runs, checks that:

- the section name is `tun_wgN` and that tunnel does not already exist;
- the region exists, is online, has WireGuard servers, and supports port forwarding if `port_forward = yes`;
- the interface key (`optN`), the interface description and the gateway name are all unused;
- the monitor IP is not already used by a gateway or as a DNS server, or a free one can be picked automatically;
- the gateway group exists;
- a template tunnel exists with outbound NAT mappings to copy.

It then prints the plan: listen port, interface, gateway, monitor IP, tier, and the rules to copy.

**With `--apply`:**

1. Registers a key with PIA, retrying if the assigned address overlaps a local subnet.
2. Writes the WireGuard **tunnel** and **peer**, the **interface** (/24, MTU 1420, MSS 1380),
   the **gateway** with its monitor, and **group membership** in one config revision.
3. Copies the template's **outbound NAT** mappings to the new interface, with the translation
   address changed to the new interface. It then adds mappings for any `nat_sources` subnet,
   and for the qBittorrent host's subnet, that are still missing.
4. Brings the tunnel up and rebuilds routes, gateway monitoring and firewall rules.
5. If `port_forward = yes`: obtains a port (creating the alias), then copies the template's
   **port-forward rule and its associated filter rule** to the new interface and alias.

Everything is recorded in **Diagnostics → Backup & Restore → Config History** as
`pia-wg: provision …`, so it can be rolled back.

> The validation and rule copying are tested; bringing a brand-new interface up uses
> WireGuard-package internals. Take a backup before the first `--apply`, and check
> Status → Gateways afterwards.

---

### refresh

```sh
php pia-wg.php refresh <tun_wgN | all>
```

Registers a **new key** on a random server in the tunnel's region, then:

1. Saves the new private and public keys, the peer key, endpoint and port, the interface
   address and the gateway address to `config.xml`.
2. Applies them live with `wg set` and `ifconfig`, without restarting other tunnels.
3. Rebuilds routes and gateway monitoring, and reloads the firewall rules.

Expect a few seconds' interruption on that tunnel. Devices in a gateway group fail over
during it.

- If PIA assigns an address that overlaps a local subnet, the script retries on another server
  (up to 3 times).
- Tunnels with `port_forward = yes` avoid servers already seen refusing port forwarding.
- After a refresh, port forwarding is re-established on the new server (new port).

Use `refresh` to move a tunnel to a different server, or to change region after editing
`region` in the INI.

---

### check

```sh
php pia-wg.php check
```

The command for cron. For every tunnel in the INI it:

1. **Stale key:** if the WireGuard handshake is older than 5 minutes, it refreshes the tunnel.
   This is the usual case when PIA drops a key. It won't retry the same tunnel within 15 minutes.
2. **Bad server:** if the pfSense gateway has been `down` or `highloss` for `down_refresh`
   seconds (default 120), it refreshes onto a **different** server, excluding the current one.
   At most one such move per tunnel every 5 minutes. Gateways marked down by hand are ignored.
3. **Port forwarding:** runs `pf` for all port-forwarding tunnels, re-binding ports, renewing
   signatures and updating aliases and qBittorrent as needed.

It sends a notification whenever it fixes something or something fails. Repeated identical
failures are not re-notified.

---

### pf

```sh
php pia-wg.php pf [tun_wgN]
```

Port forwarding for tunnels with `port_forward = yes` (all of them, or one):

1. Makes sure a **host route** to the server's VIP goes through the tunnel. The PIA
   port-forwarding API lives on that VIP, outside the tunnel's /24.
2. Gets a **signature** from PIA (valid about 2 months, renewed a day before expiry). If the
   server refuses port forwarding, it moves the tunnel to another server (up to 3 tries) and
   remembers the bad server.
3. **Binds** the port. PIA requires this at least every 15 minutes; cron handles it.
4. If the port changed: updates the **port alias** and reloads rules. Then, for tunnels without
   `pf_group`, it sets qBittorrent's port; for grouped tunnels, it points qBittorrent at the
   active tunnel's port.

A manual run prints a confirmation line, for example:

```
tun_wg2: port 44862 is forwarded and bound on toronto401 (alias PIA_PF_TUN_WG2 is current; signature valid until 2026-12-18)
PIA_CA_FAILOVER: active tunnel tun_wg2 (ca_toronto); qBittorrent on port 44862
```

The first `pf` on a tunnel that has never been refreshed by the script triggers one refresh,
to learn the server details the port-forwarding API needs.

---

### nat

```sh
php pia-wg.php nat [tun_wgN]          # check
php pia-wg.php nat [tun_wgN] --fix    # check and correct
```

Audits **outbound NAT** (manual or hybrid mode) on each tunnel's interface:

- **Wrong translation address:** a mapping on the tunnel's interface that translates to
  *another* interface's address, usually left over from copying a mapping in the GUI. The
  tunnel then sends plenty of traffic but receives almost nothing back.
- **Missing subnets:** a subnet listed in `nat_sources`, or the qBittorrent host's subnet
  (from `qbit_url`), has no mapping on the tunnel.
- **Missing port-forward rule:** a `port_forward = yes` tunnel with no port-forward rule on its
  interface using its alias. This happens when port forwarding is turned on after `provision`.

With `--fix`, it corrects the translation addresses, adds the missing mappings (translation =
the tunnel's own address), copies a missing port-forward rule and its filter rule from the
`template` tunnel or another tunnel that has one (run `pf` first so the alias exists), saves one
config revision and reloads the rules. In automatic
outbound NAT mode there is nothing to check, and it says so.

```
tun_wg3: PROBLEM: mapping for 10.0.0.0/24 translates to 'opt18ip' instead of 'opt19ip' (traffic would be dropped)
tun_wg3: PROBLEM: no outbound NAT mapping for 192.168.20.0/24 (qBittorrent host 192.168.20.20 on CLIENTS)
Run again with --fix to correct these.
```

Run it after adding or changing tunnels by hand.

---

### status

```sh
php pia-wg.php status
```

Read-only summary. For each tunnel it shows the region, interface, gateway, handshake age and
last refresh result. For port-forwarding tunnels it adds the port, last bind time, signature
expiry and any error, and for each `pf_group` it shows which tunnel qBittorrent is following.

---

## AirVPN tunnels

AirVPN tunnels sit next to PIA tunnels in the same `pia-wg.ini`, and can share gateway groups
with them. They differ from PIA in a few ways:

| | PIA | AirVPN |
|---|---|---|
| Keys | Registered by pia-wg; PIA expires them | Static, one AirVPN "device" per tunnel, from AirVPN's Config Generator |
| `refresh` / automatic recovery | New key on another server in the region | Same keys, endpoint moved to the least-loaded healthy server in the region |
| `region` | One region ID (`ca_toronto`) | Cities, country codes or server names: `New York City, Los Angeles` |
| Forwarded port | Assigned by PIA, changes with the server; non-US only | Reserved once at airvpn.org/ports (`pf_port`); same on every server, including the US |
| Credentials | `credentials` file | None. The public server list is used; keys come from the `.conf` |

### Setting one up

1. In AirVPN's **Client Area → Devices**, create a device for each tunnel (for example `pfsense-ny`
   and `pfsense-la`). Two tunnels must never share a device.
2. In the **Config Generator**, choose WireGuard, select that device and any server in the city
   you want, and download the `.conf`. Copy it to pfSense and protect it:

   ```sh
   scp airvpn-ny.conf admin@<pfsense>:/root/pia/
   chmod 600 /root/pia/airvpn-ny.conf
   ```

3. For port forwarding, reserve a port at **Client Area → Ports** and assign it to that device.
4. Add a section and provision it:

   ```ini
   [tun_wg5]
   provider     = airvpn
   config       = /root/pia/airvpn-ny.conf
   region       = New York City
   interface    = opt21
   gateway      = AIR_NY_GW
   port_forward = yes
   pf_port      = 41234
   pf_group     = US_FAILOVER
   qbit_url     = http://192.168.20.20:8080
   ```

   ```sh
   php pia-wg.php provision tun_wg5          # check
   php pia-wg.php provision tun_wg5 --apply  # build
   ```

   pia-wg starts on the least-loaded healthy server in `region`, uses the config's MTU (1320),
   preshared key and keepalive, and gives the interface a **/31** with the other address of the pair as
   gateway. That keeps gateway addresses unique, so several AirVPN tunnels can coexist.

### Moving between servers

`refresh tun_wg5` (and `check`, when the handshake is stale or the gateway stays down) moves the
tunnel to the least-loaded healthy server matching `region`, excluding the current one. Each
candidate must complete a WireGuard handshake within 20 seconds; up to three are tried. If none
answers, the previous endpoint is restored and the error is reported.

### Port forwarding

AirVPN ports don't expire or change, so `pf` simply keeps the port alias (`AIR_PF_<TUNNEL>`) at
`pf_port` and, with `pf_group`, points qBittorrent at the active tunnel's port. In a group, give
each AirVPN tunnel **its own reserved port bound to its own device**. Groups can mix PIA and AirVPN
tunnels.

---

## How the automation works

```
cron (every minute) ──► check
                         ├─ handshake stale?             → refresh (new key)
                         ├─ gateway down/highloss ≥ 2 min → refresh (different server)
                         └─ pf
                              ├─ host route to VIP via tunnel
                              ├─ signature (renew if needed / switch server if refused)
                              ├─ bindPort (keep-alive)
                              ├─ port changed → update alias, reload rules
                              └─ group: qBittorrent → port of highest-tier tunnel that's up
```

Each tunnel's current server, port and failover choice are kept in `state.json`, so runs are
cheap and changes are only made when something actually differs.

---

## Port forwarding in detail

**One-time setup:**

1. **qBittorrent** (on the client):
   - Tools → Options → Web UI: enable the Web UI, then whitelist pfSense's IP on that VLAN
     (for example `192.168.20.1/32`) under *Bypass authentication for clients in whitelisted IP subnets*.
   - Connection: turn off UPnP / NAT-PMP.
2. **INI:** `port_forward = yes`, `qbit_url = http://<client>:8080`, and, for failover pairs,
   the same `pf_group` on each tunnel.
3. Run `php pia-wg.php pf` once to create the alias(es).
4. **NAT → Port Forward** for each tunnel (`provision --apply` does this for you):

   | Field | Value |
   |---|---|
   | Interface | the tunnel's interface |
   | Protocol | TCP/UDP |
   | Destination | *&lt;interface&gt; address*, port alias `PIA_PF_<TUNNEL>` |
   | Redirect target IP | the qBittorrent machine |
   | Redirect target port | alias `PIA_PF_<TUNNEL>` |
   | NAT reflection | Disable |
   | Filter rule association | **Add associated filter rule** |

   Because the rule uses the alias, it never needs editing when the port changes.

**Failover groups:** every port-forwarding tunnel in a `pf_group` keeps its own port bound.
qBittorrent can only listen on one port, so the script points it at the **highest-tier tunnel
that is up and has a working port**, and switches it when the group fails over or recovers.

**Notes:**

- PIA does not offer port forwarding on **US** servers.
- Some PIA servers don't run the port-forwarding service and reset connections on port 19999.
  The script detects this and moves to another server.
- The port is tied to the server. A key refresh to a new server means a new port, which is
  handled automatically.

---

## Building a tunnel by hand

`provision --apply` automates this, but for reference:

1. `php pia-wg.php generate <region>`
2. **VPN → WireGuard → Tunnels:** add `tun_wgN` with an unused listen port, MTU 1420 and the
   generated **private key**. Add one **peer** with the server **public key**, **endpoint and
   port**, *Dynamic Endpoint* unchecked, Allowed IPs `0.0.0.0/0`, Keep Alive `25`.
3. **Interfaces → Assignments:** add it, then set Static IPv4 to the generated address with
   **/24**, MTU 1420 and MSS 1380.
4. **System → Routing → Gateways:** add a gateway on that interface. Use the address printed
   by `generate` (`.1` of the /24) and a **monitor IP not used anywhere else**.
5. **Firewall → NAT → Outbound** (manual mode): copy the existing tunnel mappings and change
   **both** the *Interface* **and** the *Translation address* to the new interface. Then
   `php pia-wg.php nat --fix` checks it.
6. Add the gateway to a gateway group, if you use one.
7. Add a section to `pia-wg.ini`.

---

## Notifications and logging

- **Notifications** go through pfSense's own channels (System → Advanced → Notifications), so
  configure email, Pushover or Telegram there. They are sent by **automatic** (`check`) runs
  when:
  - a key is refreshed (dropped key, or moved off a lossy server);
  - a forwarded port changes;
  - a failover group switches qBittorrent to another tunnel;
  - a refresh or port forwarding starts failing (once, not on every retry).
- **Manual** runs print to the terminal instead.
- **Syslog:** every action is logged with the tag `pia-wg` (Status → System Logs → System → General).
- **Config History:** every change the script makes to `config.xml` appears with a `pia-wg:` description.

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `wg: not found` | Very old script version. Current versions find `wg` automatically. |
| `another pia-wg run (PID …) is still running` | A real run is in progress (cron). Wait a moment. Stale locks are ignored automatically. |
| Tunnel connects, devices can't browse; tunnel **TX climbs but RX doesn't** | Outbound NAT translation address still points at another interface, or the subnet has no mapping. Run `nat --fix`. |
| Gateway Offline with recent handshake | Monitor IP not answering, or real packet loss on the server. Use **Diagnostics → Ping** (source = tunnel) to several IPs. If all lose packets, the server or path is bad: `refresh`, or try another region (`list ca --loss`). |
| Several servers in one city all lossy | Probably a congested path or city at that time. Use another region for that tier. |
| `pf`: connection refused on 19999 | That server has no port-forwarding service. The script switches servers automatically. |
| `pf` request goes out the WAN | Fixed by the automatic host route to the server VIP. Check with `route -n get <vip>`. |
| Everything suddenly goes through OpenVPN | An OpenVPN client pulled `0.0.0.0/1` routes. Check `netstat -rn \| grep "/1"`, and enable *Don't pull routes* on the client. |
| Some apps fail through a tunnel (TLS handshake errors) | Try a different port. Some non-standard ports (for example NNTP 563) may be blocked on some exits; 443 almost always works. |

Useful commands:

```sh
php /root/pia/pia-wg.php status
wg show                                        # live handshakes and transfer
route -n get <ip> | egrep "gateway|interface"  # which path an address takes
cat /root/pia/state.json                       # what the script remembers
```

---

## Security notes

- `credentials` holds your PIA password in plain text. Keep it `chmod 600`. The script warns
  if it isn't.
- If you put `qbit_pass` in `pia-wg.ini`, make that file `chmod 600` too. Prefer IP
  whitelisting in qBittorrent instead.
- The private keys the script generates are written to `config.xml`, like any WireGuard tunnel
  you create in the GUI. They pass through a temporary root-only file and are never placed on
  a command line.
- All PIA API calls verify TLS against PIA's CA certificate.

---

## Limitations

- PIA's API is undocumented; behaviour may change without notice.
- Port forwarding: non-US regions only, one forwarded port per tunnel, and qBittorrent listens
  on one port at a time (handled with `pf_group`).
- Detection runs once a minute, so the fastest automatic reaction to a dead or lossy server is
  about `down_refresh` seconds (minimum 60).
- `provision --apply` creates new interfaces using WireGuard-package internals and has not been
  tested against every pfSense or package version. Back up first.
- IPv4 only. PIA's tunnels carry no IPv6, and pia-wg ignores AirVPN's IPv6 address.
- AirVPN: server moves assume all AirVPN servers share one WireGuard public key, as they do today.
  If that changes, moves fail their handshake check and the old server is kept.

## Disclaimer

This project is not affiliated with, endorsed by, or supported by Private Internet Access,
Netgate or the pfSense project. Use it at your own risk.

## License

[MIT](LICENSE)
