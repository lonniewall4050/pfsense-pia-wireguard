#!/usr/local/bin/php -q
<?php
/*
 * pia-wg.php v1.0.0 - PIA WireGuard key and region manager for pfSense
 * https://github.com/<you>/pfsense-pia-wireguard  (MIT License)
 *
 * Talks to Private Internet Access's WireGuard API directly from pfSense
 * (no WSL, bash, jq or wg-quick needed) and can write a fresh key into an
 * existing pfSense tunnel when PIA drops the old one.
 *
 * Usage:
 *   pia-wg.php list [text] [-l|--loss]  List PIA regions (id, name, port forwarding).
 *                                   -l adds latency (sorted fastest first); --loss also
 *                                   pings each region's WireGuard server for packet loss.
 *                                   Text 'pf' shows only port-forwarding regions.
 *   pia-wg.php generate <region>    Register a new key in <region> and print a
 *                                   WireGuard config. Changes nothing on pfSense.
 *   pia-wg.php refresh <tun|all>    New key for a configured tunnel, written into
 *                                   pfSense and applied live.
 *   pia-wg.php check                Refresh any configured tunnel whose handshake
 *                                   is stale. Meant for cron.
 *   pia-wg.php status               Show configured tunnels and handshake age.
 *   pia-wg.php provision <tun> [--apply]
 *                                   Validate a new [tun_wgN] section and show the plan;
 *                                   with --apply, build the tunnel, peer, interface,
 *                                   gateway, group membership and NAT rules.
 *   pia-wg.php nat [tun] [--fix]    Check outbound NAT on tunnel interfaces: translation
 *                                   address and mappings for nat_sources / qBittorrent's
 *                                   subnet. --fix corrects them.
 *   pia-wg.php pf [tun]             Port forwarding: get/keep PIA's forwarded port for
 *                                   tunnels with port_forward = yes, update the pfSense
 *                                   port alias and qBittorrent. 'check' also does this.
 *
 * Files (all in /root/pia):
 *   credentials     line 1 = PIA username (p1234567), line 2 = password. chmod 600.
 *   pia-wg.ini      one [tun_wgN] section per tunnel (see pia-wg.ini.example).
 *   ca.rsa.4096.crt PIA's CA certificate (downloaded automatically if missing).
 *   state.json      last refresh times/results (created automatically).
 *
 * PIA's API is undocumented and may change. Based on the calls made by
 * https://github.com/pia-foss/manual-connections
 */

define('VERSION',       '1.0.0');
define('BASE',          '/root/pia');
define('CRED',          BASE . '/credentials');
define('CONF',          BASE . '/pia-wg.ini');
define('CA',            BASE . '/ca.rsa.4096.crt');
define('STATE',         BASE . '/state.json');
define('LOCK',          BASE . '/.pid');
// wg lives in /usr/bin on FreeBSD 13+/pfSense 2.6+, /usr/local/bin on older builds.
define('WG', (function () {
	foreach (['/usr/bin/wg', '/usr/local/bin/wg', '/sbin/wg', '/usr/sbin/wg'] as $p) {
		if (is_executable($p)) {
			return $p;
		}
	}
	$found = trim((string)shell_exec('command -v wg 2>/dev/null'));
	return $found !== '' ? $found : '/usr/bin/wg';
})());
define('STALE_SECS',    300);   // handshake older than this = tunnel considered dead
define('COOLDOWN_SECS', 900);   // don't auto-refresh the same tunnel more often than this
define('GW_DOWN_SECS',  120);   // gateway down/high loss this long = move to another server
                                // (per tunnel: down_refresh = <seconds> in pia-wg.ini)
define('GW_COOLDOWN',   300);   // minimum gap between loss-triggered refreshes of one tunnel
define('CA_URL',        'https://raw.githubusercontent.com/pia-foss/manual-connections/master/ca.rsa.4096.crt');
define('TOKEN_URL',     'https://www.privateinternetaccess.com/api/client/v2/token');
define('SERVERS_URL',   'https://serverlist.piaservers.net/vpninfo/servers/v6');

/* ---------- helpers ---------- */

function out($m)  { fwrite(STDOUT, $m . PHP_EOL); }
function err($m)  { fwrite(STDERR, $m . PHP_EOL); }
function fail($m) { err("ERROR: $m"); exit(1); }

function logmsg($m) {
	out($m);
	@syslog(LOG_NOTICE, "pia-wg: $m");
}

function run($cmd) {
	exec($cmd . ' 2>&1', $o, $rc);
	if ($rc !== 0) {
		throw new Exception("command failed ($rc): $cmd\n" . implode("\n", $o));
	}
	return $o;
}

function http($url, $opts = []) {
	$ch = curl_init($url);
	$defaults = [
		CURLOPT_RETURNTRANSFER => true,
		CURLOPT_CONNECTTIMEOUT => 10,
		CURLOPT_TIMEOUT        => 30,
		CURLOPT_FOLLOWLOCATION => true,
		CURLOPT_SSL_VERIFYPEER => true,
		CURLOPT_SSL_VERIFYHOST => 2,
	];
	curl_setopt_array($ch, $opts + $defaults);
	$body = curl_exec($ch);
	$cerr = curl_error($ch);
	$code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
	if ($body === false) {
		throw new Exception("request failed: $cerr");
	}
	if ($code >= 400) {
		throw new Exception("HTTP $code from " . parse_url($url, PHP_URL_HOST));
	}
	return $body;
}

function load_ini() {
	if (!is_file(CONF)) {
		fail("missing " . CONF . " (copy pia-wg.ini.example and edit it)");
	}
	$ini = parse_ini_file(CONF, true, INI_SCANNER_RAW);
	if ($ini === false) {
		fail("could not parse " . CONF);
	}
	foreach ($ini as $tun => $c) {
		foreach (['region', 'interface', 'gateway'] as $k) {
			if (empty($c[$k])) {
				fail("[$tun] in " . CONF . " is missing '$k'");
			}
		}
		$ini[$tun] = array_map(function ($v) { return trim($v, " \"'"); }, $c);
	}
	return $ini;
}

function load_state() {
	$s = @json_decode(@file_get_contents(STATE), true);
	return is_array($s) ? $s : [];
}

function save_state($s) {
	file_put_contents(STATE, json_encode($s, JSON_PRETTY_PRINT));
	@chmod(STATE, 0600);
}

/* ---------- PIA API ---------- */

function ensure_ca() {
	if (is_file(CA) && strpos(file_get_contents(CA), 'BEGIN CERTIFICATE') !== false) {
		return;
	}
	$pem = http(CA_URL);
	if (strpos($pem, 'BEGIN CERTIFICATE') === false) {
		throw new Exception("downloaded CA certificate looks wrong");
	}
	file_put_contents(CA, $pem);
	@chmod(CA, 0644);
}

function pia_token() {
	$lines = @file(CRED, FILE_IGNORE_NEW_LINES);
	if (!$lines || count($lines) < 2) {
		fail("put your PIA username on line 1 and password on line 2 of " . CRED);
	}
	$perms = fileperms(CRED) & 0077;
	if ($perms !== 0) {
		err("WARNING: " . CRED . " is readable by other users; run: chmod 600 " . CRED);
	}
	$body = http(TOKEN_URL, [
		CURLOPT_POST       => true,
		CURLOPT_POSTFIELDS => ['username' => trim($lines[0]), 'password' => $lines[1]],
	]);
	$j = json_decode($body, true);
	if (empty($j['token'])) {
		throw new Exception("PIA login failed - check the username/password in " . CRED);
	}
	return $j['token'];
}

function pia_regions() {
	$body = http(SERVERS_URL);
	$first = strtok($body, "\n");          // JSON is the first line; a signature follows
	$j = json_decode($first, true);
	if (!isset($j['regions'])) {
		throw new Exception("could not parse PIA server list");
	}
	return $j['regions'];
}

function find_region($regions, $id) {
	foreach ($regions as $r) {
		if ($r['id'] === $id) {
			return $r;
		}
	}
	throw new Exception("unknown region '$id' - run: pia-wg.php list");
}

function wg_keypair() {
	$priv = trim(shell_exec(WG . ' genkey'));
	$p = proc_open([WG, 'pubkey'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
	if (!is_resource($p)) {
		throw new Exception("could not run wg pubkey");
	}
	fwrite($pipes[0], $priv . "\n");
	fclose($pipes[0]);
	$pub = trim(stream_get_contents($pipes[1]));
	fclose($pipes[1]);
	fclose($pipes[2]);
	proc_close($p);
	if (strlen($priv) !== 44 || strlen($pub) !== 44) {
		throw new Exception("WireGuard key generation failed (is the WireGuard package installed?)");
	}
	return [$priv, $pub];
}

/* Register a public key with one of the region's WireGuard servers. */
function pia_addkey($region, $token, $pub, $exclude_ips = []) {
	$servers = $region['servers']['wg'] ?? [];
	if (!$servers) {
		throw new Exception("region {$region['id']} has no WireGuard servers");
	}
	shuffle($servers);
	$last = 'no servers tried';
	foreach ($servers as $s) {
		if (in_array($s['ip'], $exclude_ips, true)) {
			continue;
		}
		try {
			$url = "https://{$s['cn']}:1337/addKey?" . http_build_query(['pt' => $token, 'pubkey' => $pub]);
			$body = http($url, [
				CURLOPT_RESOLVE => ["{$s['cn']}:1337:{$s['ip']}"],
				CURLOPT_CAINFO  => CA,
			]);
			$j = json_decode($body, true);
			if (($j['status'] ?? '') === 'OK') {
				$j['peer_ip'] = explode('/', $j['peer_ip'])[0];
				$j['server_cn'] = $s['cn'];
				return $j;
			}
			$last = "{$s['cn']}: " . substr($body, 0, 200);
		} catch (Throwable $e) {
			$last = "{$s['cn']}: " . $e->getMessage();
		}
	}
	throw new Exception("could not register key in {$region['id']} ($last)");
}

/* ---------- pfSense ---------- */

function pfsense_includes() {
	foreach (['globals.inc', 'config.inc', 'functions.inc', 'util.inc', 'interfaces.inc',
	          'gwlb.inc', 'system.inc', 'notices.inc', 'shaper.inc'] as $f) {
		if (stream_resolve_include_path($f) !== false) {
			require_once($f);
		}
	}
}

function network_addr($ip, $mask) {
	$m = $mask == 0 ? 0 : (~0 << (32 - $mask)) & 0xFFFFFFFF;
	return ip2long($ip) & $m;
}

/* Gateway for the tunnel: .1 of the interface subnet, or PIA's server VIP for /32. */
function pick_gateway($ip, $mask, $r) {
	if ((int)$mask >= 31) {
		return $r['server_vip'];
	}
	return long2ip(network_addr($ip, (int)$mask) + 1);
}

/* Does $ip/$mask overlap any other assigned interface's subnet? */
function overlaps_other_interface($ip, $mask, $skip_ifkey) {
	foreach (config_get_path('interfaces', []) as $key => $ifc) {
		if ($key === $skip_ifkey || empty($ifc['ipaddr']) || !is_ipaddrv4($ifc['ipaddr'])) {
			continue;
		}
		$m = min((int)$mask, (int)($ifc['subnet'] ?? 32));
		if (network_addr($ip, $m) === network_addr($ifc['ipaddr'], $m)) {
			return $ifc['descr'] ?? $key;
		}
	}
	return false;
}

function index_by($items, $field, $value) {
	foreach ($items as $i => $it) {
		if (($it[$field] ?? null) === $value) {
			return $i;
		}
	}
	return null;
}

function handshake_age($tun) {
	exec(WG . ' show ' . escapeshellarg($tun) . ' latest-handshakes 2>/dev/null', $o, $rc);
	if ($rc !== 0 || !$o) {
		return null;                        // tunnel not running / unknown
	}
	$ts = (int)(preg_split('/\s+/', trim($o[0]))[1] ?? 0);
	return $ts === 0 ? PHP_INT_MAX : time() - $ts;
}

/* Full refresh of one configured tunnel. Returns a one-line summary. */
function refresh_tunnel($tun, $c, $exclude = []) {
	pfsense_includes();
	$ifkey = $c['interface'];
	$gwname = $c['gateway'];

	// Locate everything in config.xml before touching PIA.
	$tunnels = config_get_path('installedpackages/wireguard/tunnels/item', []);
	$ti = index_by($tunnels, 'name', $tun);
	if ($ti === null) {
		throw new Exception("$tun not found under VPN > WireGuard > Tunnels");
	}
	$peers = config_get_path('installedpackages/wireguard/peers/item', []);
	$pis = array_keys(array_filter($peers, function ($p) use ($tun) { return ($p['tun'] ?? '') === $tun; }));
	if (count($pis) !== 1) {
		throw new Exception("expected exactly 1 peer on $tun, found " . count($pis));
	}
	$pi = $pis[0];
	if (config_get_path("interfaces/$ifkey/if") !== $tun) {
		throw new Exception("interface '$ifkey' is not assigned to $tun (check 'interface' in " . CONF . ")");
	}
	$gws = config_get_path('gateways/gateway_item', []);
	$gi = index_by($gws, 'name', $gwname);
	if ($gi === null) {
		throw new Exception("gateway '$gwname' not found under System > Routing > Gateways");
	}
	$mask = config_get_path("interfaces/$ifkey/subnet", '24');
	$oldIp = config_get_path("interfaces/$ifkey/ipaddr");
	$oldServerKey = $peers[$pi]['publickey'] ?? '';
	$keepalive = ($peers[$pi]['persistentkeepalive'] ?? '') ?: '25';
	$rows = $peers[$pi]['allowedips']['row'] ?? [];
	if (isset($rows['address'])) {
		$rows = [$rows];                    // single row parsed as a plain array
	}
	$allowed = [];
	foreach ($rows as $row) {
		$allowed[] = "{$row['address']}/{$row['mask']}";
	}
	if (!$allowed) {
		$allowed = ['0.0.0.0/0'];
	}

	// Register a new key, retrying if PIA hands out an address that collides with a local subnet.
	ensure_ca();
	$token = pia_token();
	$region = find_region(pia_regions(), $c['region']);
	$tried = $exclude;
	for ($attempt = 1; ; $attempt++) {
		[$priv, $pub] = wg_keypair();
		$r = pia_addkey($region, $token, $pub, $tried);
		$clash = overlaps_other_interface($r['peer_ip'], $mask, $ifkey);
		if (!$clash) {
			break;
		}
		$tried[] = $r['server_ip'];
		if ($attempt >= 3) {
			throw new Exception("PIA keeps assigning addresses that overlap '$clash'; try again later");
		}
		logmsg("$tun: {$r['peer_ip']}/$mask overlaps $clash, trying another server");
	}
	$newIp = $r['peer_ip'];
	$newGw = pick_gateway($newIp, $mask, $r);

	// 1. Save to config.xml so it survives reboots.
	config_set_path("installedpackages/wireguard/tunnels/item/$ti/privatekey", $priv);
	config_set_path("installedpackages/wireguard/tunnels/item/$ti/publickey", $pub);
	config_set_path("installedpackages/wireguard/peers/item/$pi/publickey", $r['server_key']);
	config_set_path("installedpackages/wireguard/peers/item/$pi/endpoint", $r['server_ip']);
	config_set_path("installedpackages/wireguard/peers/item/$pi/port", (string)$r['server_port']);
	config_set_path("interfaces/$ifkey/ipaddr", $newIp);
	config_set_path("gateways/gateway_item/$gi/gateway", $newGw);
	write_config("pia-wg: new PIA key for $tun ({$c['region']}, {$r['server_cn']})");

	// 2. Apply live without restarting anything else.
	$tmp = tempnam(BASE, 'k');
	chmod($tmp, 0600);
	file_put_contents($tmp, $priv . "\n");
	try {
		run(WG . ' set ' . escapeshellarg($tun) . ' private-key ' . escapeshellarg($tmp));
	} finally {
		unlink($tmp);
	}
	if ($oldServerKey && $oldServerKey !== $r['server_key']) {
		exec(WG . ' set ' . escapeshellarg($tun) . ' peer ' . escapeshellarg($oldServerKey) . ' remove 2>&1');
	}
	run(WG . ' set ' . escapeshellarg($tun) . ' peer ' . escapeshellarg($r['server_key'])
		. ' endpoint ' . escapeshellarg("{$r['server_ip']}:{$r['server_port']}")
		. ' allowed-ips ' . escapeshellarg(implode(',', $allowed))
		. ' persistent-keepalive ' . escapeshellarg($keepalive));
	if ($oldIp && $oldIp !== $newIp && is_ipaddrv4($oldIp)) {
		exec('/sbin/ifconfig ' . escapeshellarg($tun) . ' inet ' . escapeshellarg($oldIp) . ' -alias 2>&1');
	}
	run('/sbin/ifconfig ' . escapeshellarg($tun) . ' inet ' . escapeshellarg("$newIp/$mask") . ' alias');

	// 3. Rebuild routes, gateway monitoring and firewall rules for the new gateway.
	system_routing_configure();
	setup_gateways_monitor();
	// Reload firewall rules through pfSense's own script so every helper it needs is loaded.
	run('/etc/rc.filter_configure_sync');

	$r['summary'] = "$tun -> {$c['region']} ({$r['server_cn']} {$r['server_ip']}), address $newIp/$mask, gateway $newGw";
	return $r;
}

/* ---------- port forwarding ---------- */

/* Call PIA's port-forwarding API on the server's VIP, sourced from the tunnel address
 * so pfSense routes it through that tunnel. */
function pf_request($srv, $path, $params, $srcIp) {
	$url = "https://{$srv['cn']}:19999/$path?" . http_build_query($params);
	$body = http($url, [
		CURLOPT_RESOLVE   => ["{$srv['cn']}:19999:{$srv['vip']}"],
		CURLOPT_CAINFO    => CA,
		CURLOPT_INTERFACE => $srcIp,
		CURLOPT_TIMEOUT   => 20,
	]);
	$j = json_decode($body, true);
	if (($j['status'] ?? '') !== 'OK') {
		throw new Exception("PIA $path failed: " . substr(trim($body), 0, 200));
	}
	return $j;
}

/* PIA's port-forwarding API lives on the server's VIP, which is outside the tunnel's /24,
 * so without a host route pfSense would send it out the WAN. Pin it to the tunnel. */
function ensure_vip_route($tun, $vip) {
	exec('/sbin/route -n get ' . escapeshellarg($vip) . ' 2>/dev/null', $o);
	foreach ($o as $line) {
		if (preg_match('/^\s*interface:\s*(\S+)/', $line, $m) && $m[1] === $tun) {
			return;
		}
	}
	exec('/sbin/route -q delete -host ' . escapeshellarg($vip) . ' 2>/dev/null');
	run('/sbin/route -q add -host ' . escapeshellarg($vip) . ' -iface ' . escapeshellarg($tun));
}

function pf_alias_name($tun, $c) {
	return $c['pf_alias'] ?? ('PIA_PF_' . strtoupper(preg_replace('/[^A-Za-z0-9_]/', '_', $tun)));
}

/* Create or update a pfSense port alias holding the forwarded port, then reload rules. */
function set_port_alias($name, $port, $tun) {
	pfsense_includes();
	$aliases = config_get_path('aliases/alias', []);
	$i = index_by($aliases, 'name', $name);
	if ($i === null) {
		$aliases[] = ['name' => $name, 'type' => 'port', 'address' => (string)$port,
			'descr' => "PIA forwarded port for $tun (managed by pia-wg)", 'detail' => 'PIA forwarded port'];
	} else {
		$aliases[$i]['type'] = 'port';
		$aliases[$i]['address'] = (string)$port;
	}
	config_set_path('aliases/alias', $aliases);
	write_config("pia-wg: forwarded port for $tun is now $port");
	run('/etc/rc.filter_configure_sync');
}

function qhttp($url, $post, $headers, $withHeaders = false) {
	$ch = curl_init($url);
	curl_setopt_array($ch, [
		CURLOPT_RETURNTRANSFER => true,
		CURLOPT_CONNECTTIMEOUT => 5,
		CURLOPT_TIMEOUT        => 15,
		CURLOPT_POST           => true,
		CURLOPT_POSTFIELDS     => $post,
		CURLOPT_HTTPHEADER     => $headers,
		CURLOPT_HEADER         => $withHeaders,
	]);
	$body = curl_exec($ch);
	$code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
	if ($body === false) {
		throw new Exception("qBittorrent not reachable: " . curl_error($ch));
	}
	if ($code >= 400) {
		throw new Exception("qBittorrent returned HTTP $code (check Web UI auth/whitelist)");
	}
	return $body;
}

/* Point qBittorrent's listening port at the forwarded port via its Web API. */
function qbit_set_port($c, $port) {
	$base = rtrim($c['qbit_url'] ?? '', '/');
	if ($base === '') {
		return 'qBittorrent not configured (set qbit_url) - change its listening port by hand';
	}
	$headers = ["Referer: $base", "Origin: $base"];
	if (($c['qbit_user'] ?? '') !== '') {
		$resp = qhttp("$base/api/v2/auth/login",
			['username' => $c['qbit_user'], 'password' => $c['qbit_pass'] ?? ''], $headers, true);
		if (!preg_match('/^set-cookie:\s*(SID=[^;\s]+)/mi', $resp, $m)) {
			throw new Exception("qBittorrent login failed (check qbit_user/qbit_pass)");
		}
		$headers[] = "Cookie: {$m[1]}";
	}
	qhttp("$base/api/v2/app/setPreferences",
		['json' => json_encode(['listen_port' => (int)$port, 'upnp' => false, 'random_port' => false])], $headers);
	return "qBittorrent listening port set to $port";
}

/* Gateway names and tiers of a pfSense gateway group (tier 1 = preferred; 'Never' members skipped). */
function group_tiers($group) {
	pfsense_includes();
	foreach (config_get_path('gateways/gateway_group', []) as $g) {
		if (($g['name'] ?? '') !== $group) {
			continue;
		}
		$items = $g['item'] ?? [];
		if (!is_array($items)) {
			$items = [$items];
		}
		$tiers = [];
		foreach ($items as $it) {
			[$gw, $tier] = array_pad(explode('|', $it), 2, '0');
			if ((int)$tier > 0) {
				$tiers[$gw] = (int)$tier;
			}
		}
		return $tiers;
	}
	throw new Exception("gateway group '$group' not found under System > Routing > Gateway Groups");
}

/* Is a gateway currently usable (not down / marked down / high loss)? */
function gateway_usable($name) {
	static $status = null;
	if ($status === null) {
		pfsense_includes();
		$status = function_exists('return_gateways_status') ? return_gateways_status(true) : [];
	}
	$s = strtolower($status[$name]['status'] ?? 'down');
	return !preg_match('/down|highloss/', $s);
}

/* For each pf_group, point qBittorrent at the forwarded port of the highest-tier tunnel
 * that is up and has a working port. */
function pf_apply_groups($ini, $touched, $auto) {
	$groups = [];
	foreach ($ini as $tun => $c) {
		if (strtolower(trim($c['port_forward'] ?? '')) === 'yes' && !empty($c['pf_group'])) {
			$groups[$c['pf_group']][] = $tun;
		}
	}
	$rc = 0;
	foreach ($groups as $g => $tuns) {
		if (!array_intersect($tuns, $touched)) {
			continue;
		}
		$state = load_state();
		$gs = $state['_groups'][$g] ?? [];
		try {
			$tiers = group_tiers($g);
			$order = [];
			foreach ($tuns as $t) {
				$gw = $ini[$t]['gateway'];
				if (!isset($tiers[$gw])) {
					throw new Exception("gateway $gw ($t) is not an active member of $g");
				}
				$order[$t] = $tiers[$gw];
			}
			asort($order);
			$active = null;
			foreach (array_keys($order) as $t) {
				$s = $state[$t] ?? [];
				if (gateway_usable($ini[$t]['gateway']) && ($s['pf_result'] ?? '') === 'ok' && !empty($s['pf_port'])) {
					$active = $t;
					break;
				}
			}
			if ($active === null) {
				if (($gs['active'] ?? '') !== '') {
					$msg = "$g: no tunnel has a working forwarded port; qBittorrent left on port " . ($gs['qbit_port'] ?? '?');
					logmsg($msg);
					if ($auto) {
						notify_all_remote("pia-wg: $msg");
					}
				} elseif (!$auto) {
					out("$g: no tunnel has a working forwarded port yet");
				}
				$gs['active'] = '';
			} else {
				$port = (int)$state[$active]['pf_port'];
				if (($gs['active'] ?? '') !== $active || (int)($gs['qbit_port'] ?? 0) !== $port) {
					$q = qbit_set_port($ini[$active], $port);
					$msg = "$g: port forwarding now follows $active ({$ini[$active]['region']}), port $port; $q";
					logmsg($msg);
					if ($auto && !empty($gs['active'])) {
						notify_all_remote("pia-wg: $msg");
					}
					$gs = ['active' => $active, 'qbit_port' => $port];
				} elseif (!$auto) {
					out("$g: active tunnel $active ({$ini[$active]['region']}); qBittorrent on port $port");
				}
			}
		} catch (Throwable $e) {
			err("$g: " . $e->getMessage());
			@syslog(LOG_ERR, "pia-wg: $g: " . $e->getMessage());
			$rc = 1;
		}
		$state = load_state();
		$state['_groups'][$g] = $gs;
		save_state($state);
	}
	return $rc;
}

/* Keep port forwarding alive for every tunnel with port_forward = yes. */
function cmd_pf($ini, $only = '', $auto = false) {
	$rc = 0;
	$matched = 0;
	$touched = [];
	if ($only !== '' && !isset($ini[$only])) {
		fail("no [$only] section in " . CONF . " (sections found: " . implode(', ', array_keys($ini)) . ")");
	}
	foreach ($ini as $tun => $c) {
		if ($only !== '' && $only !== $tun) {
			continue;
		}
		if (strtolower(trim($c['port_forward'] ?? '')) !== 'yes') {
			if ($only !== '') {
				fail("[$tun] does not have 'port_forward = yes' in " . CONF);
			}
			continue;
		}
		$matched++;
		$touched[] = $tun;
		$state = load_state();
		$st = $state[$tun] ?? [];
		$prevResult = $st['pf_result'] ?? '';
		try {
			pfsense_includes();
			$ip = config_get_path("interfaces/{$c['interface']}/ipaddr");
			if (!is_ipaddrv4($ip)) {
				throw new Exception("interface {$c['interface']} has no IPv4 address");
			}
			// Right after a key refresh the new handshake can take a few seconds.
			for ($i = 0, $age = handshake_age($tun); $age !== null && $age > STALE_SECS && $i < 10; $i++) {
				sleep(2);
				$age = handshake_age($tun);
			}
			if ($age === null || $age > STALE_SECS) {
				throw new Exception("tunnel is down (handshake " . ($age === null ? 'none' : "{$age}s ago") . "); waiting for refresh");
			}
			// PIA's port-forwarding API needs the server name and VIP, which only addKey returns.
			$eo = [];
			exec(WG . ' show ' . escapeshellarg($tun) . ' endpoints 2>/dev/null', $eo);
			$endpointIp = explode(':', preg_split('/\s+/', trim($eo[0] ?? ''))[1] ?? '')[0];
			if (empty($st['server']['vip']) || ($st['server']['ip'] ?? '') !== $endpointIp) {
				logmsg("$tun: learning server details for port forwarding (one key refresh)");
				$refresh = cmd_refresh($tun, $ini, $auto);
				if ($refresh !== 0) {
					throw new Exception("refresh failed; see above");
				}
				$state = load_state();
				$st = $state[$tun];
				$ip = config_get_path("interfaces/{$c['interface']}/ipaddr");
			}
			$srv = $st['server'];
			if (empty($srv['vip'])) {
				throw new Exception("PIA did not return a server VIP for $tun; run: pia-wg.php refresh $tun");
			}
			if (!empty($st['pf_route']) && $st['pf_route'] !== $srv['vip']) {
				exec('/sbin/route -q delete -host ' . escapeshellarg($st['pf_route']) . ' 2>/dev/null');
			}
			ensure_vip_route($tun, $srv['vip']);
			$st['pf_route'] = $srv['vip'];

			// A signature is valid for about two months; renew a day before it expires.
			if (empty($st['pf_signature']) || ($st['pf_expires'] ?? 0) < time() + 86400) {
				ensure_ca();
				$region = find_region(pia_regions(), $c['region']);
				if (empty($region['port_forward'])) {
					throw new Exception("region {$c['region']} does not support port forwarding");
				}
				for ($try = 1; ; $try++) {
					try {
						$j = pf_request($srv, 'getSignature', ['token' => pia_token()], $ip);
						break;
					} catch (Throwable $e) {
						// Some PIA servers don't run the port-forwarding service; move to another one.
						if ($try >= 3 || !preg_match('/refused|Failed to connect/i', $e->getMessage())) {
							throw $e;
						}
						$st['pf_bad_servers'] = array_slice(array_values(array_unique(array_merge($st['pf_bad_servers'] ?? [], [$srv['ip']]))), -20);
						$state = load_state();
						$state[$tun]['pf_bad_servers'] = $st['pf_bad_servers'];
						save_state($state);
						logmsg("$tun: {$srv['cn']} refuses port forwarding; switching to another {$c['region']} server");
						if (cmd_refresh($tun, $ini, $auto, $st['pf_bad_servers']) !== 0) {
							throw new Exception("refresh failed; see above");
						}
						$state = load_state();
						$st = array_merge($st, $state[$tun]);
						$srv = $st['server'];
						$ip = config_get_path("interfaces/{$c['interface']}/ipaddr");
						for ($w = 0; $w < 10 && (handshake_age($tun) ?? PHP_INT_MAX) > STALE_SECS; $w++) {
							sleep(2);
						}
						ensure_vip_route($tun, $srv['vip']);
						$st['pf_route'] = $srv['vip'];
					}
				}
				$payload = json_decode(base64_decode($j['payload']), true);
				if (empty($payload['port'])) {
					throw new Exception("PIA getSignature returned no port");
				}
				$st['pf_payload'] = $j['payload'];
				$st['pf_signature'] = $j['signature'];
				$st['pf_port'] = (int)$payload['port'];
				$st['pf_expires'] = strtotime($payload['expires_at'] ?? '+59 days') ?: time() + 59 * 86400;
				logmsg("$tun: PIA assigned forwarded port {$st['pf_port']}");
			}

			// bindPort must be repeated at least every 15 minutes (cron runs check every 5).
			try {
				pf_request($srv, 'bindPort', ['payload' => $st['pf_payload'], 'signature' => $st['pf_signature']], $ip);
			} catch (Throwable $e) {
				unset($st['pf_signature']);  // get a fresh signature next run
				throw $e;
			}
			$st['pf_last_bind'] = time();

			if (($st['pf_applied'] ?? 0) !== $st['pf_port']) {
				$alias = pf_alias_name($tun, $c);
				set_port_alias($alias, $st['pf_port'], $tun);
				$q = empty($c['pf_group'])
					? qbit_set_port($c, $st['pf_port'])
					: "qBittorrent follows the active tunnel in {$c['pf_group']}";
				$st['pf_applied'] = $st['pf_port'];
				$msg = "$tun: forwarded port is now {$st['pf_port']} (alias $alias updated; $q)";
				logmsg($msg);
				if ($auto) {
					notify_all_remote("pia-wg: $msg");
				}
			}
			$st['pf_result'] = 'ok';
			unset($st['pf_error']);
			if (!$auto) {
				out("$tun: port {$st['pf_port']} is forwarded and bound on {$srv['cn']} (alias " . pf_alias_name($tun, $c)
					. " is current; signature valid until " . date('Y-m-d', $st['pf_expires']) . ")");
			}
		} catch (Throwable $e) {
			$st['pf_result'] = 'fail';
			$st['pf_error'] = $e->getMessage();
			err("$tun: port forwarding: " . $e->getMessage());
			@syslog(LOG_ERR, "pia-wg: $tun port forwarding: " . $e->getMessage());
			if ($auto && $prevResult !== 'fail') {
				pfsense_includes();
				notify_all_remote("pia-wg: port forwarding on $tun failed: " . $e->getMessage());
			}
			$rc = 1;
		}
		$state = load_state();
		$state[$tun] = array_merge($state[$tun] ?? [], $st);
		save_state($state);
	}
	$rc |= pf_apply_groups($ini, $touched, $auto);
	if ($matched === 0 && !$auto) {
		out("No tunnels have 'port_forward = yes' in " . CONF . " - nothing to do.");
	}
	return $rc;
}

/* ---------- provisioning ---------- */

define('MONITOR_CANDIDATES', ['9.9.9.10', '149.112.112.10', '208.67.222.222', '208.67.220.220',
	'8.8.8.8', '8.8.4.4', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3', '94.140.14.140', '94.140.15.141']);

function as_list($v) {
	if ($v === null || $v === '') {
		return [];
	}
	return (is_array($v) && !isset($v['name']) && !isset($v['interface']) && array_keys($v) === range(0, count($v) - 1)) ? $v : [$v];
}

/* Check a [tun_wgN] section against PIA and pfSense. Returns [errors, warnings, plan]. */
function provision_plan($tun, $c, $ini, $regions) {
	pfsense_includes();
	$e = $w = [];
	$p = ['tun' => $tun];

	if (!preg_match('/^tun_wg\d+$/', $tun)) {
		$e[] = "section name must look like tun_wgN (got '$tun')";
	}
	foreach (config_get_path('installedpackages/wireguard/tunnels/item', []) as $t) {
		if (($t['name'] ?? '') === $tun) {
			$e[] = "$tun already exists under VPN > WireGuard (use refresh, not provision)";
		}
	}
	// Region
	$region = null;
	foreach ($regions as $r) {
		if ($r['id'] === $c['region']) {
			$region = $r;
		}
	}
	if (!$region) {
		$e[] = "region '{$c['region']}' does not exist (run: pia-wg.php list " . explode('_', $c['region'])[0] . ")";
	} else {
		if (empty($region['servers']['wg'])) {
			$e[] = "region {$c['region']} has no WireGuard servers";
		}
		if (!empty($region['offline'])) {
			$e[] = "region {$c['region']} is currently offline";
		}
		if (strtolower($c['port_forward'] ?? '') === 'yes' && empty($region['port_forward'])) {
			$e[] = "region {$c['region']} does not support port forwarding";
		}
		$p['region'] = $region;
	}
	// Interface key
	$ifkey = $c['interface'];
	if (!preg_match('/^opt\d+$/', $ifkey)) {
		$e[] = "interface must be an unused optN key (got '$ifkey')";
	} elseif (config_get_path("interfaces/$ifkey") !== null) {
		$e[] = "interface $ifkey is already assigned (to " . config_get_path("interfaces/$ifkey/if", '?') . ")";
	}
	$p['ifkey'] = $ifkey;
	$p['descr'] = $c['descr'] ?? preg_replace('/_?GW$/i', '', $c['gateway']);
	foreach (config_get_path('interfaces', []) as $k => $ifc) {
		if (strcasecmp($ifc['descr'] ?? '', $p['descr']) === 0) {
			$e[] = "an interface is already named '{$p['descr']}' ($k); set descr = <name> in the section";
		}
	}
	// Gateway
	foreach (config_get_path('gateways/gateway_item', []) as $g) {
		if (($g['name'] ?? '') === $c['gateway']) {
			$e[] = "gateway '{$c['gateway']}' already exists";
		}
	}
	if (!preg_match('/^[A-Za-z0-9_]+$/', $c['gateway'])) {
		$e[] = "gateway name may only contain letters, digits and _";
	}
	// Monitor IP: unused by other gateways and not a DNS server
	$used = [];
	foreach (config_get_path('gateways/gateway_item', []) as $g) {
		$used[] = $g['monitor'] ?? '';
		$used[] = $g['gateway'] ?? '';
	}
	foreach (as_list(config_get_path('system/dnsserver', [])) as $d) {
		$used[] = $d;
	}
	if (!empty($c['monitor'])) {
		if (in_array($c['monitor'], $used, true)) {
			$e[] = "monitor {$c['monitor']} is already used by another gateway or as a DNS server";
		}
		$p['monitor'] = $c['monitor'];
	} else {
		foreach (MONITOR_CANDIDATES as $m) {
			if (!in_array($m, $used, true)) {
				$p['monitor'] = $m;
				break;
			}
		}
		if (empty($p['monitor'])) {
			$e[] = "no free monitor IP; set monitor = <ip> in the section";
		}
	}
	// Listen port: next free after existing tunnels
	$ports = [51820];
	foreach (config_get_path('installedpackages/wireguard/tunnels/item', []) as $t) {
		$ports[] = (int)($t['listenport'] ?? 0);
	}
	$p['listenport'] = max($ports) + 1;
	// Gateway group and template tunnel (for NAT rules to copy)
	$p['group'] = $c['pf_group'] ?? ($c['group'] ?? '');
	$p['template'] = $c['template'] ?? '';
	if ($p['group'] !== '') {
		try {
			$tiers = group_tiers($p['group']);
			$p['tier'] = (int)($c['tier'] ?? (max($tiers ?: [0]) + 1));
			if ($p['template'] === '') {
				foreach ($ini as $t => $tc) {
					if ($t !== $tun && ($tc['pf_group'] ?? ($tc['group'] ?? '')) === $p['group']) {
						$p['template'] = $t;
						break;
					}
				}
			}
		} catch (Throwable $ex) {
			$e[] = $ex->getMessage();
		}
	} else {
		$w[] = "no pf_group/group set: the tunnel will not be added to any gateway group";
	}
	if ($p['template'] === '') {
		foreach ($ini as $t => $tc) {
			if ($t !== $tun && config_get_path("interfaces/{$tc['interface']}/if") === $t) {
				$p['template'] = $t;
				break;
			}
		}
	}
	if ($p['template'] === '' || !isset($ini[$p['template']])) {
		$e[] = "need an existing tunnel to copy NAT rules from; set template = tun_wgN";
	} else {
		$p['tpl_if'] = $ini[$p['template']]['interface'];
		$n = 0;
		foreach (as_list(config_get_path('nat/outbound/rule', [])) as $r) {
			$n += (($r['interface'] ?? '') === $p['tpl_if']) ? 1 : 0;
		}
		if ($n === 0 && !required_nat_sources($c)) {
			$e[] = "template {$p['template']} ({$p['tpl_if']}) has no outbound NAT mappings to copy; set nat_sources = <subnet>[, ...]";
		}
		$p['nat_count'] = $n;
	}
	if (strtolower($c['port_forward'] ?? '') === 'yes') {
		$p['alias'] = pf_alias_name($tun, $c);
		if (empty($c['qbit_url'])) {
			$w[] = "port_forward = yes but no qbit_url: qBittorrent will not be updated";
		}
	}
	return [$e, $w, $p];
}

/* Copy the template tunnel's port-forward (and its associated filter rule) to the new tunnel. */
function clone_port_forward($p, $tplTun, $tplCfg) {
	$tplAlias = pf_alias_name($tplTun, $tplCfg);
	$rules = as_list(config_get_path('nat/rule', []));
	$filters = as_list(config_get_path('filter/rule', []));
	$added = 0;
	foreach ($rules as $r) {
		if (($r['interface'] ?? '') !== $p['tpl_if'] || ($r['destination']['port'] ?? '') !== $tplAlias) {
			continue;
		}
		$id = 'nat_' . bin2hex(random_bytes(6));
		$n = $r;
		$n['interface'] = $p['ifkey'];
		$n['destination']['network'] = $p['ifkey'] . 'ip';
		$n['destination']['port'] = $p['alias'];
		if (($n['local-port'] ?? '') === $tplAlias) {
			$n['local-port'] = $p['alias'];
		}
		$n['descr'] = "qBittorrent via {$p['descr']} (pia-wg)";
		$oldId = $r['associated-rule-id'] ?? '';
		$n['associated-rule-id'] = $oldId !== '' ? $id : '';
		$n['created'] = ['time' => (string)time(), 'username' => 'pia-wg'];
		unset($n['updated']);
		$rules[] = $n;
		if ($oldId !== '' && $oldId !== 'pass') {
			foreach ($filters as $f) {
				if (($f['associated-rule-id'] ?? '') === $oldId) {
					$nf = $f;
					$nf['interface'] = $p['ifkey'];
					if (($nf['destination']['port'] ?? '') === $tplAlias) {
						$nf['destination']['port'] = $p['alias'];
					}
					$nf['associated-rule-id'] = $id;
					$nf['tracker'] = (string)(time() . random_int(100, 999));
					$nf['descr'] = 'NAT ' . $n['descr'];
					unset($nf['updated']);
					$filters[] = $nf;
					break;
				}
			}
		}
		$added++;
	}
	if ($added) {
		config_set_path('nat/rule', $rules);
		config_set_path('filter/rule', $filters);
	}
	return $added;
}

function cmd_provision($tun, $ini, $apply) {
	if (!isset($ini[$tun])) {
		fail("no [$tun] section in " . CONF);
	}
	$c = $ini[$tun];
	ensure_ca();
	[$e, $w, $p] = provision_plan($tun, $c, $ini, pia_regions());
	out("Plan for $tun:");
	if (isset($p['region'])) {
		out("  region       {$c['region']} ({$p['region']['name']}), port forwarding " . (!empty($p['region']['port_forward']) ? 'supported' : 'not supported'));
	}
	out("  tunnel       $tun, listen port {$p['listenport']}, MTU 1420, 1 peer (0.0.0.0/0, keepalive 25)");
	out("  interface    {$p['ifkey']} named {$p['descr']}, /24, MTU 1420, MSS 1380");
	out("  gateway      {$c['gateway']}, monitor " . ($p['monitor'] ?? '?'));
	if ($p['group'] !== '') {
		out("  group        add to {$p['group']} as tier " . ($p['tier'] ?? '?'));
	}
	if (!empty($p['template'])) {
		out("  outbound NAT copy " . ($p['nat_count'] ?? 0) . " mapping(s) from {$p['template']} ({$p['tpl_if']}), translation -> {$p['descr']} address");
	}
	foreach (required_nat_sources($c) as $net => $why) {
		out("  outbound NAT ensure $net is mapped ($why)");
	}
	if (!empty($p['alias'])) {
		out("  port fwd     alias {$p['alias']}, copy {$p['template']}'s port-forward rule + filter rule to {$p['descr']}");
	}
	foreach ($w as $x) {
		out("  WARNING: $x");
	}
	if ($e) {
		foreach ($e as $x) {
			err("  ERROR: $x");
		}
		return 1;
	}
	if (!$apply) {
		out("Validation passed. Run again with --apply to build it.");
		return 0;
	}

	// 1. Register a key with PIA (retry if the address overlaps a local subnet).
	$token = pia_token();
	$tried = [];
	for ($i = 1; ; $i++) {
		[$priv, $pub] = wg_keypair();
		$r = pia_addkey($p['region'], $token, $pub, $tried);
		if (!($clash = overlaps_other_interface($r['peer_ip'], 24, $p['ifkey']))) {
			break;
		}
		$tried[] = $r['server_ip'];
		if ($i >= 3) {
			fail("PIA keeps assigning addresses that overlap '$clash'; try again later");
		}
	}
	$gwip = pick_gateway($r['peer_ip'], 24, $r);
	logmsg("$tun: registered with {$r['server_cn']} ({$r['server_ip']}), address {$r['peer_ip']}/24");

	// 2. Write everything into config.xml in one revision.
	$tunnels = as_list(config_get_path('installedpackages/wireguard/tunnels/item', []));
	$tunnels[] = ['name' => $tun, 'enabled' => 'yes', 'descr' => $p['descr'], 'listenport' => (string)$p['listenport'],
		'privatekey' => $priv, 'publickey' => $pub, 'mtu' => '1420'];
	config_set_path('installedpackages/wireguard/tunnels/item', $tunnels);
	$peers = as_list(config_get_path('installedpackages/wireguard/peers/item', []));
	$peers[] = ['enabled' => 'yes', 'tun' => $tun, 'descr' => "{$p['descr']}_PEER1",
		'endpoint' => $r['server_ip'], 'port' => (string)$r['server_port'], 'persistentkeepalive' => '25',
		'publickey' => $r['server_key'], 'presharedkey' => '',
		'allowedips' => ['row' => [['address' => '0.0.0.0', 'mask' => '0', 'descr' => '']]]];
	config_set_path('installedpackages/wireguard/peers/item', $peers);
	config_set_path("interfaces/{$p['ifkey']}", ['descr' => $p['descr'], 'if' => $tun, 'enable' => '',
		'ipaddr' => $r['peer_ip'], 'subnet' => '24', 'gateway' => $c['gateway'], 'mtu' => '1420', 'mss' => '1380',
		'spoofmac' => '']);
	$gws = as_list(config_get_path('gateways/gateway_item', []));
	$gws[] = ['interface' => $p['ifkey'], 'gateway' => $gwip, 'name' => $c['gateway'], 'weight' => '1',
		'ipprotocol' => 'inet', 'descr' => "PIA {$c['region']} (pia-wg)", 'monitor' => $p['monitor']];
	config_set_path('gateways/gateway_item', $gws);
	if ($p['group'] !== '') {
		$groups = as_list(config_get_path('gateways/gateway_group', []));
		foreach ($groups as &$g) {
			if (($g['name'] ?? '') === $p['group']) {
				$items = as_list($g['item'] ?? []);
				$items[] = "{$c['gateway']}|{$p['tier']}|address";
				$g['item'] = $items;
			}
		}
		unset($g);
		config_set_path('gateways/gateway_group', $groups);
	}
	$out = as_list(config_get_path('nat/outbound/rule', []));
	foreach ($out as $rule) {
		if (($rule['interface'] ?? '') !== $p['tpl_if']) {
			continue;
		}
		$n = $rule;
		$n['interface'] = $p['ifkey'];
		if (($n['target'] ?? '') === $p['tpl_if'] . 'ip') {
			$n['target'] = $p['ifkey'] . 'ip';
		}
		$n['descr'] = trim(($n['descr'] ?? '') . " ({$p['descr']}, pia-wg)");
		unset($n['created'], $n['updated']);
		$out[] = $n;
	}
	config_set_path('nat/outbound/rule', $out);
	[$natFix] = audit_tunnel_nat($tun, $c, true);   // add qBittorrent/nat_sources subnets if missing
	foreach ($natFix as $x) {
		out("$tun: outbound NAT: added - $x");
	}
	write_config("pia-wg: provision $tun ({$c['region']}) as {$p['descr']}");

	// 3. Bring it up: tunnel, interface, routes, gateway monitoring, firewall.
	$wginc = '/usr/local/pkg/wireguard/includes/wg.inc';
	$synced = false;
	if (is_file($wginc)) {
		require_once($wginc);
		if (function_exists('wg_tunnel_sync')) {
			try {
				wg_tunnel_sync([$tun], true, true);
				$synced = true;
			} catch (Throwable $ex) {
				err("wg_tunnel_sync failed (" . $ex->getMessage() . "); creating the tunnel directly");
			}
		}
	}
	if (!$synced || handshake_age($tun) === null) {
		exec('/sbin/ifconfig ' . escapeshellarg($tun) . ' 2>/dev/null', $o, $exists);
		if ($exists !== 0) {
			run('/sbin/ifconfig wg create name ' . escapeshellarg($tun));
		}
		$tmp = tempnam(BASE, 'k');
		chmod($tmp, 0600);
		file_put_contents($tmp, $priv . "\n");
		try {
			run(WG . ' set ' . escapeshellarg($tun) . ' listen-port ' . (int)$p['listenport']
				. ' private-key ' . escapeshellarg($tmp)
				. ' peer ' . escapeshellarg($r['server_key'])
				. ' endpoint ' . escapeshellarg("{$r['server_ip']}:{$r['server_port']}")
				. ' allowed-ips 0.0.0.0/0 persistent-keepalive 25');
		} finally {
			unlink($tmp);
		}
		exec('/sbin/ifconfig ' . escapeshellarg($tun) . ' group WireGuard 2>/dev/null');
		run('/sbin/ifconfig ' . escapeshellarg($tun) . ' mtu 1420 up');
	}
	interface_configure($p['ifkey']);
	system_routing_configure();
	setup_gateways_monitor();
	run('/etc/rc.filter_configure_sync');
	for ($i = 0; $i < 15 && (handshake_age($tun) ?? PHP_INT_MAX) > STALE_SECS; $i++) {
		sleep(2);
	}
	$age = handshake_age($tun);
	out("$tun: " . ($age !== null && $age <= STALE_SECS ? "handshake OK ({$age}s ago)" : "WARNING: no handshake yet - check VPN > WireGuard > Status"));

	$state = load_state();
	$state[$tun]['server'] = ['cn' => $r['server_cn'], 'vip' => $r['server_vip'] ?? '', 'ip' => $r['server_ip']];
	$state[$tun]['result'] = 'ok';
	$state[$tun]['last_attempt'] = $state[$tun]['last_ok'] = time();
	save_state($state);

	// 4. Port forwarding: get a port (creates the alias), then copy the template's NAT rule.
	$rc = 0;
	if (!empty($p['alias'])) {
		$rc |= cmd_pf($ini, $tun);
		if (load_state()[$tun]['pf_port'] ?? 0) {
			$tplTun = $p['template'];
			$n = clone_port_forward($p, $tplTun, $ini[$tplTun]);
			if ($n) {
				write_config("pia-wg: port forward for $tun copied from $tplTun");
				run('/etc/rc.filter_configure_sync');
				out("$tun: copied $n port-forward rule(s) from $tplTun");
			} else {
				out("$tun: WARNING: $tplTun has no port-forward rule using " . pf_alias_name($tplTun, $ini[$tplTun]) . "; add one by hand");
			}
		}
	}
	out("$tun provisioned. Check Status > Gateways for {$c['gateway']} (should turn Online within a minute).");
	return $rc;
}

/* Subnets that must have outbound NAT on a tunnel: nat_sources from the INI plus the
 * subnet holding the qBittorrent host (from qbit_url). Returns ['192.168.20.0/24' => why]. */
function required_nat_sources($c) {
	$need = [];
	foreach (preg_split('/[\s,]+/', trim($c['nat_sources'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) as $net) {
		$need[$net] = 'nat_sources';
	}
	$host = parse_url($c['qbit_url'] ?? '', PHP_URL_HOST);
	if ($host && is_ipaddrv4($host)) {
		foreach (config_get_path('interfaces', []) as $k => $ifc) {
			$ip = $ifc['ipaddr'] ?? '';
			$m = (int)($ifc['subnet'] ?? 32);
			if (is_ipaddrv4($ip) && $m < 32 && network_addr($ip, $m) === network_addr($host, $m)) {
				$need[long2ip(network_addr($ip, $m)) . "/$m"] = "qBittorrent host $host on " . ($ifc['descr'] ?? $k);
				break;
			}
		}
	}
	return $need;
}

/* Audit (and optionally fix) outbound NAT on one tunnel interface. Returns list of findings. */
function audit_tunnel_nat($tun, $c, $fix) {
	$ifkey = $c['interface'];
	$want = $ifkey . 'ip';
	$rules = as_list(config_get_path('nat/outbound/rule', []));
	$found = [];
	$findings = [];
	$changed = false;
	foreach ($rules as $i => $r) {
		if (($r['interface'] ?? '') !== $ifkey || isset($r['disabled'])) {
			continue;
		}
		$src = $r['source']['network'] ?? '';
		$found[$src] = true;
		$t = $r['target'] ?? '';
		if ($t !== '' && $t !== $want && preg_match('/^[a-z]+\d*ip$/', $t)) {
			$findings[] = "mapping for $src translates to '$t' instead of '$want' (traffic would be dropped)";
			if ($fix) {
				$rules[$i]['target'] = $want;
				$changed = true;
			}
		}
	}
	foreach (required_nat_sources($c) as $net => $why) {
		if (!isset($found[$net])) {
			$findings[] = "no outbound NAT mapping for $net ($why)";
			if ($fix) {
				$rules[] = ['interface' => $ifkey, 'ipprotocol' => 'inet', 'protocol' => 'any',
					'source' => ['network' => $net], 'destination' => ['any' => ''],
					'target' => $want, 'descr' => "$net via $tun (pia-wg)"];
				$changed = true;
			}
		}
	}
	if ($fix && $changed) {
		config_set_path('nat/outbound/rule', $rules);
	}
	return [$findings, $changed];
}

function cmd_nat($ini, $only, $fix) {
	pfsense_includes();
	if (config_get_path('nat/outbound/mode') === 'automatic') {
		out("Outbound NAT is in automatic mode; pfSense creates tunnel mappings itself. Nothing to check.");
		return 0;
	}
	$problems = 0;
	$anyChange = false;
	foreach ($ini as $tun => $c) {
		if ($only !== '' && $only !== $tun) {
			continue;
		}
		if (config_get_path("interfaces/{$c['interface']}/if") !== $tun) {
			out("$tun: skipped (interface {$c['interface']} is not assigned to $tun yet)");
			continue;
		}
		[$f, $changed] = audit_tunnel_nat($tun, $c, $fix);
		$anyChange = $anyChange || $changed;
		if (!$f) {
			out("$tun: outbound NAT OK");
		}
		foreach ($f as $x) {
			out("$tun: " . ($fix ? 'FIXED: ' : 'PROBLEM: ') . $x);
			$problems++;
		}
	}
	if ($anyChange) {
		write_config("pia-wg: outbound NAT corrected for tunnels");
		run('/etc/rc.filter_configure_sync');
	} elseif ($problems && !$fix) {
		out("Run again with --fix to correct these.");
	}
	return ($problems && !$fix) ? 1 : 0;
}

/* ---------- commands ---------- */

/* TCP connect time (ms) to each IP:port, measured in parallel from pfSense's default route. */
function measure_latency($targets, $timeoutMs = 1500) {
	$mh = curl_multi_init();
	$handles = [];
	foreach ($targets as $key => $ip) {
		$ch = curl_init("http://$ip:443/");
		curl_setopt_array($ch, [
			CURLOPT_CONNECT_ONLY      => true,
			CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
			CURLOPT_TIMEOUT_MS        => $timeoutMs + 500,
		]);
		curl_multi_add_handle($mh, $ch);
		$handles[$key] = $ch;
	}
	do {
		curl_multi_exec($mh, $running);
		if ($running) {
			curl_multi_select($mh, 0.2);
		}
	} while ($running);
	$out = [];
	foreach ($handles as $key => $ch) {
		$t = curl_getinfo($ch, CURLINFO_CONNECT_TIME);
		$out[$key] = (curl_errno($ch) === 0 && $t > 0) ? (int)max(1, round($t * 1000)) : null;
		curl_multi_remove_handle($mh, $ch);
	}
	return $out;
}

/* Packet loss (%) to each IP: 10 quick pings each, run in parallel batches. */
function measure_loss($targets, $count = 10) {
	$out = [];
	foreach (array_chunk($targets, 25, true) as $batch) {
		$procs = [];
		foreach ($batch as $key => $ip) {
			$cmd = sprintf('/sbin/ping -q -c %d -i 0.2 -t %d %s 2>/dev/null', $count, (int)ceil($count * 0.2) + 3, escapeshellarg($ip));
			$procs[$key] = proc_open($cmd, [1 => ['pipe', 'w']], $pipes);
			$procs[$key] = [$procs[$key], $pipes[1]];
		}
		foreach ($procs as $key => [$p, $pipe]) {
			$text = stream_get_contents($pipe);
			fclose($pipe);
			proc_close($p);
			$out[$key] = preg_match('/([\d.]+)% packet loss/', $text, $m) ? (float)$m[1] : null;
		}
	}
	return $out;
}

function cmd_list($args) {
	$filter = '';
	$latency = $loss = false;
	foreach ($args as $a) {
		if ($a === '--latency' || $a === '-l') {
			$latency = true;
		} elseif ($a === '--loss') {
			$latency = $loss = true;
		} else {
			$filter = $a;
		}
	}
	$regions = pia_regions();
	usort($regions, function ($a, $b) { return strcmp($a['id'], $b['id']); });
	$rows = [];
	foreach ($regions as $r) {
		$note = trim((!empty($r['offline']) ? 'offline ' : '') . (empty($r['servers']['wg']) ? 'no-wireguard' : ''));
		$text = "{$r['id']} {$r['name']} " . (!empty($r['port_forward']) ? 'pf' : '') . " $note";
		if ($filter !== '' && stripos($text, $filter) === false
			&& !(strtolower($filter) === 'pf' && !empty($r['port_forward']))) {
			continue;
		}
		$rows[$r['id']] = ['r' => $r, 'note' => $note,
			'meta' => $r['servers']['meta'][0]['ip'] ?? ($r['servers']['wg'][0]['ip'] ?? null),
			'wg'   => $r['servers']['wg'][0]['ip'] ?? null];
	}
	if ($latency) {
		err("Measuring latency to " . count($rows) . " regions from pfSense (over the WAN)...");
		$lat = measure_latency(array_filter(array_map(function ($x) { return $x['meta']; }, $rows)));
		foreach ($rows as $id => &$row) {
			$row['ms'] = $lat[$id] ?? null;
		}
		unset($row);
		uasort($rows, function ($a, $b) {
			return ($a['ms'] ?? PHP_INT_MAX) <=> ($b['ms'] ?? PHP_INT_MAX);
		});
	}
	if ($loss) {
		err("Measuring packet loss (10 pings per WireGuard server)...");
		$lossv = measure_loss(array_filter(array_map(function ($x) { return $x['wg']; }, $rows)));
		foreach ($rows as $id => &$row) {
			$row['loss'] = $lossv[$id] ?? null;
		}
		unset($row);
	}
	$hdr = sprintf("%-26s %-30s %-4s", 'REGION ID', 'NAME', 'PF')
		. ($latency ? sprintf(" %8s", 'LATENCY') : '') . ($loss ? sprintf(" %6s", 'LOSS') : '') . " NOTE";
	out($hdr);
	foreach ($rows as $id => $row) {
		$r = $row['r'];
		$line = sprintf("%-26s %-30s %-4s", $id, $r['name'], !empty($r['port_forward']) ? 'yes' : 'no');
		if ($latency) {
			$line .= sprintf(" %8s", $row['ms'] !== null ? "{$row['ms']} ms" : 'timeout');
		}
		if ($loss) {
			$line .= sprintf(" %6s", $row['loss'] !== null ? rtrim(rtrim(number_format($row['loss'], 1), '0'), '.') . '%' : '-');
		}
		out("$line {$row['note']}");
	}
}

function cmd_generate($regionId) {
	ensure_ca();
	$token = pia_token();
	$region = find_region(pia_regions(), $regionId);
	[$priv, $pub] = wg_keypair();
	$r = pia_addkey($region, $token, $pub);
	$gw24 = pick_gateway($r['peer_ip'], 24, $r);
	out("# {$region['name']} ({$region['id']}) - {$r['server_cn']}");
	out("# Generated " . date('Y-m-d H:i') . ". Put this into pfSense soon; PIA drops unused keys.");
	out("[Interface]");
	out("PrivateKey = $priv");
	out("Address = {$r['peer_ip']}");
	out("");
	out("[Peer]");
	out("PublicKey = {$r['server_key']}");
	out("AllowedIPs = 0.0.0.0/0");
	out("Endpoint = {$r['server_ip']}:{$r['server_port']}");
	out("PersistentKeepalive = 25");
	out("");
	out("# pfSense: interface IPv4 {$r['peer_ip']} /24, gateway $gw24");
	out("# Port forwarding available in this region: " . (!empty($region['port_forward']) ? 'yes' : 'no'));
}

function cmd_refresh($which, $ini, $auto = false, $exclude = [], $reason = '') {
	$state = load_state();
	$names = $which === 'all' ? array_keys($ini) : [$which];
	$rc = 0;
	foreach ($names as $tun) {
		if (!isset($ini[$tun])) {
			fail("no [$tun] section in " . CONF);
		}
		$prev = $state[$tun]['result'] ?? '';
		$state[$tun]['last_attempt'] = time();
		try {
			// Tunnels that forward ports avoid servers already seen refusing port forwarding.
			$avoid = array_merge($exclude, strtolower($ini[$tun]['port_forward'] ?? '') === 'yes'
				? ($state[$tun]['pf_bad_servers'] ?? []) : []);
			$r = refresh_tunnel($tun, $ini[$tun], $avoid);
			$summary = $r['summary'];
			$state[$tun]['server'] = ['cn' => $r['server_cn'], 'vip' => $r['server_vip'] ?? '', 'ip' => $r['server_ip']];
			foreach (['pf_payload', 'pf_signature', 'pf_port', 'pf_expires'] as $k) {
				unset($state[$tun][$k]);          // new server = new forwarded port
			}
			$state[$tun]['result'] = 'ok';
			$state[$tun]['last_ok'] = time();
			$state[$tun]['summary'] = $summary;
			logmsg("refreshed $summary");
			if ($auto) {
				notify_all_remote("pia-wg: " . ($reason !== '' ? $reason : "PIA dropped the key for $tun") . "; new key registered. $summary");
			}
		} catch (Throwable $e) {
			$state[$tun]['result'] = 'fail';
			$state[$tun]['error'] = $e->getMessage();
			err("$tun: refresh failed: " . $e->getMessage());
			@syslog(LOG_ERR, "pia-wg: $tun refresh failed: " . $e->getMessage());
			if ($auto && $prev !== 'fail') {
				pfsense_includes();
				notify_all_remote("pia-wg: could not refresh $tun: " . $e->getMessage());
			}
			$rc = 1;
		}
		save_state($state);
	}
	return $rc;
}

/* Raw pfSense gateway status string (online, down, loss, highloss, force_down, ...). */
function gateway_status($name) {
	static $status = null;
	if ($status === null) {
		pfsense_includes();
		$status = function_exists('return_gateways_status') ? return_gateways_status(true) : [];
	}
	return strtolower($status[$name]['status'] ?? 'unknown');
}

function cmd_check($ini) {
	$state = load_state();
	$due = [];
	$lossDue = [];
	foreach ($ini as $tun => $c) {
		// A tunnel can be connected yet useless (heavy packet loss on PIA's server).
		// pfSense marks its gateway down; if that lasts, move the tunnel to another server.
		// 'force_down' (Mark Gateway as Down) is deliberately ignored.
		$gs = gateway_status($c['gateway']);
		$bad = in_array($gs, ['down', 'highloss'], true);
		if ($bad) {
			$state[$tun]['gw_down_since'] = $state[$tun]['gw_down_since'] ?? time();
		} else {
			unset($state[$tun]['gw_down_since']);
		}
		$limit = max(60, (int)($c['down_refresh'] ?? GW_DOWN_SECS));
		if ($bad && time() - $state[$tun]['gw_down_since'] >= $limit
			&& time() - ($state[$tun]['last_attempt'] ?? 0) >= GW_COOLDOWN) {
			$lossDue[$tun] = $gs;
			continue;
		}

		$age = handshake_age($tun);
		if ($age === null) {
			err("$tun: not running (is it enabled under VPN > WireGuard?) - skipping");
			continue;
		}
		if ($age <= STALE_SECS) {
			continue;
		}
		$since = time() - ($state[$tun]['last_attempt'] ?? 0);
		if ($since < COOLDOWN_SECS) {
			continue;                       // tried recently; give it time
		}
		$due[] = $tun;
	}
	save_state($state);
	$rc = 0;
	foreach ($due as $tun) {
		$rc |= cmd_refresh($tun, $ini, true);
	}
	foreach ($lossDue as $tun => $gs) {
		$cur = $state[$tun]['server']['ip'] ?? '';
		logmsg("$tun: gateway {$ini[$tun]['gateway']} has been '$gs' for over "
			. max(60, (int)($ini[$tun]['down_refresh'] ?? GW_DOWN_SECS)) . "s; moving to another server");
		$rc |= cmd_refresh($tun, $ini, true, $cur !== '' ? [$cur] : [], "$tun gateway was '$gs' (packet loss), moved to another server");
		$state = load_state();
		unset($state[$tun]['gw_down_since']);
		save_state($state);
	}
	$rc |= cmd_pf($ini, '', true);
	return $rc;
}

function cmd_status($ini) {
	$state = load_state();
	foreach ($ini as $tun => $c) {
		$age = handshake_age($tun);
		$hs = $age === null ? 'not running' : ($age === PHP_INT_MAX ? 'never' : "{$age}s ago");
		out("$tun  region={$c['region']}  interface={$c['interface']}  gateway={$c['gateway']}  handshake=$hs");
		if (!empty($state[$tun]['last_attempt'])) {
			out("    last refresh " . date('Y-m-d H:i', $state[$tun]['last_attempt']) . ": "
				. ($state[$tun]['result'] ?? '?')
				. (($state[$tun]['result'] ?? '') === 'fail' ? ' - ' . ($state[$tun]['error'] ?? '') : ''));
		}
		if (strtolower($c['port_forward'] ?? '') === 'yes') {
			$s = $state[$tun] ?? [];
			out("    port forward: " . (!empty($s['pf_port']) ? "port {$s['pf_port']}" : 'no port yet')
				. (!empty($s['pf_last_bind']) ? ", last bind " . date('H:i', $s['pf_last_bind']) : '')
				. (!empty($s['pf_expires']) ? ", signature expires " . date('Y-m-d', $s['pf_expires']) : '')
				. (($s['pf_result'] ?? '') === 'fail' ? " - FAILING: " . ($s['pf_error'] ?? '') : ''));
		}
	}
	foreach ($state['_groups'] ?? [] as $g => $gs) {
		out("group $g: qBittorrent follows " . (($gs['active'] ?? '') !== '' ? "{$gs['active']} on port {$gs['qbit_port']}" : 'no tunnel (none has a working port)'));
	}
}

/* ---------- main ---------- */

if (!is_dir(BASE)) {
	mkdir(BASE, 0700, true);
}
$cmd = $argv[1] ?? '';
$arg = $argv[2] ?? '';

// Only commands that change pfSense need the lock; list/generate/status can always run.
// A PID file (not flock) is used: daemons pfSense restarts during a refresh, such as
// dpinger, would inherit an flock'd file descriptor and hold the lock forever.
function lock_acquire($cmd) {
	$old = @file_get_contents(LOCK);
	if ($old !== false) {
		$pid = (int)strtok($old, ' ');
		if ($pid > 0 && $pid !== getmypid()) {
			$running = trim((string)shell_exec('/bin/ps -p ' . $pid . ' -o command= 2>/dev/null'));
			if (strpos($running, 'pia-wg') !== false) {
				fail("another pia-wg run (PID $pid) is still running: $running");
			}
		}
	}
	file_put_contents(LOCK, getmypid() . ' ' . $cmd . ' ' . date('Y-m-d H:i:s') . PHP_EOL);
	register_shutdown_function(function () {
		$cur = @file_get_contents(LOCK);
		if ($cur !== false && (int)strtok($cur, ' ') === getmypid()) {
			@unlink(LOCK);
		}
	});
}
@unlink(BASE . '/.lock');                 // lock file used by earlier versions
if (in_array($cmd, ['refresh', 'check', 'pf', 'provision', 'nat'], true)) {
	lock_acquire($cmd);
}

try {
	switch ($cmd) {
		case 'list':
			cmd_list(array_slice($argv, 2));
			exit(0);
		case 'generate':
			if ($arg === '') {
				fail("usage: pia-wg.php generate <region-id>");
			}
			cmd_generate($arg);
			exit(0);
		case 'refresh':
			if ($arg === '') {
				fail("usage: pia-wg.php refresh <tun_wgN|all>");
			}
			exit(cmd_refresh($arg, load_ini()));
		case 'check':
			exit(cmd_check(load_ini()));
		case 'status':
			cmd_status(load_ini());
			exit(0);
		case 'pf':
			exit(cmd_pf(load_ini(), $arg));
		case 'nat':
			$t = ($arg !== '' && $arg !== '--fix') ? $arg : '';
			exit(cmd_nat(load_ini(), $t, in_array('--fix', $argv, true)));
		case 'provision':
			if ($arg === '') {
				fail("usage: pia-wg.php provision <tun_wgN> [--apply]");
			}
			exit(cmd_provision($arg, load_ini(), in_array('--apply', $argv, true)));
		default:
			out("usage: pia-wg.php list [text] [-l|--loss] | generate <region> | refresh <tun|all> | check | status | pf [tun] | provision <tun> [--apply] | nat [tun] [--fix]");
			exit($cmd === '' ? 0 : 1);
	}
} catch (Throwable $e) {
	fail($e->getMessage());
}
