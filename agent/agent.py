"""NetSentinel endpoint agent (FR-01,02,03,10; NFR-01,03,07,08).
States: Stopped -> Initializing -> Monitoring -> Transmitting Data -> (Analyzing is server-side) ; Error/Connection Lost
Run as Administrator on Windows for full process info."""
import os, sys, time, uuid, socket, collections, platform, subprocess, json, ipaddress, re
from datetime import datetime, timezone
import psutil, requests

# MAC OUI → vendor (top ~150 common vendors, covers most home/office devices)
_OUI = {
    "00:00:0C":"Cisco","00:1A:2B":"Cisco","00:1B:54":"Cisco","00:1C:57":"Cisco",
    "00:50:56":"VMware","00:0C:29":"VMware","00:15:5D":"Microsoft Hyper-V",
    "00:1A:7D":"Dell","14:18:77":"Dell","18:03:73":"Dell","B8:CA:3A":"Dell",
    "00:1E:4F":"Dell","F8:DB:88":"Dell","18:66:DA":"Dell",
    "AC:1F:6B":"HP","3C:D9:2B":"HP","00:1F:29":"HP","B4:99:BA":"HP",
    "00:26:55":"HP","10:60:4B":"HP","00:17:A4":"HP",
    "00:50:F2":"Microsoft","28:18:78":"Microsoft","7C:1E:52":"Microsoft",
    "00:03:FF":"Microsoft","00:0D:3A":"Microsoft","00:12:5A":"Microsoft",
    "00:1D:D8":"Microsoft","00:22:48":"Microsoft","28:18:78":"Microsoft",
    "00:17:FA":"Microsoft","00:1B:77":"Intel","00:21:6A":"Intel",
    "8C:8D:28":"Intel","A4:C3:F0":"Intel","00:02:B3":"Intel",
    "54:27:1E":"Intel","8C:EC:4B":"Intel","00:1F:3C":"Intel",
    "F4:8E:38":"Apple","AC:BC:32":"Apple","00:1B:63":"Apple",
    "F0:18:98":"Apple","34:36:3B":"Apple","60:03:08":"Apple",
    "A8:66:7F":"Apple","08:6D:41":"Apple","B8:FF:61":"Apple",
    "7C:04:D0":"Apple","88:1D:FC":"Apple","3C:22:FB":"Apple",
    "0C:4D:E9":"Apple","78:4F:43":"Apple","90:CD:B6":"Apple",
    "98:01:A7":"Apple","AC:CF:5C":"Apple","B8:8D:12":"Apple",
    "D0:E1:40":"Apple","E0:AC:CB":"Apple","F0:99:BF":"Apple",
    "00:26:B9":"Apple","10:40:F3":"Apple","20:AB:37":"Apple",
    "24:AB:81":"Apple","30:F7:C5":"Apple","40:98:AD":"Apple",
    "48:43:7C":"Apple","50:EA:D6":"Apple","60:92:17":"Apple",
    "68:9C:70":"Apple","70:3E:AC":"Apple","80:BE:05":"Apple",
    "84:B1:53":"Apple","8C:00:6D":"Apple","90:60:F1":"Apple",
    "98:9E:63":"Apple","A4:5E:60":"Apple","B4:F0:AB":"Apple",
    "BC:4C:C4":"Apple","C8:1E:E7":"Apple","D0:03:DF":"Apple",
    "D8:96:95":"Apple","E4:9A:DC":"Apple","F0:D1:A9":"Apple",
    "28:CF:DA":"Apple","58:1F:AA":"Apple","38:0F:4A":"Apple",
    "EC:35:86":"Samsung","00:16:32":"Samsung","00:1D:25":"Samsung",
    "00:23:39":"Samsung","00:26:37":"Samsung","14:49:E0":"Samsung",
    "1C:62:B8":"Samsung","20:64:32":"Samsung","24:4B:03":"Samsung",
    "30:19:66":"Samsung","38:16:D1":"Samsung","40:0E:85":"Samsung",
    "50:01:BB":"Samsung","58:4F:5E":"Samsung","60:6B:BD":"Samsung",
    "6C:2F:2C":"Samsung","78:1F:DB":"Samsung","84:38:38":"Samsung",
    "88:9B:39":"Samsung","90:18:7C":"Samsung","98:52:B1":"Samsung",
    "A0:21:B7":"Samsung","A8:9F:BA":"Samsung","B0:72:BF":"Samsung",
    "BC:20:A4":"Samsung","CC:07:AB":"Samsung","D0:22:BE":"Samsung",
    "D8:57:EF":"Samsung","E4:40:E2":"Samsung","F4:7B:5E":"Samsung",
    "FC:00:12":"Samsung",
    "00:17:9A":"TP-Link","00:19:E0":"TP-Link","14:CC:20":"TP-Link",
    "18:A6:F7":"TP-Link","1C:3B:F3":"TP-Link","20:0C:C8":"TP-Link",
    "30:B5:C2":"TP-Link","50:C7:BF":"TP-Link","54:AF:97":"TP-Link",
    "58:00:E3":"TP-Link","60:32:B1":"TP-Link","64:70:02":"TP-Link",
    "70:4F:57":"TP-Link","7C:8B:CA":"TP-Link","84:16:F9":"TP-Link",
    "90:F6:52":"TP-Link","98:DA:C4":"TP-Link","A4:2B:B0":"TP-Link",
    "B0:95:75":"TP-Link","B4:B0:24":"TP-Link","C0:4A:00":"TP-Link",
    "C8:0E:14":"TP-Link","D8:0D:17":"TP-Link","E8:94:F6":"TP-Link",
    "F4:EC:38":"TP-Link","FC:D7:33":"TP-Link",
    "00:1A:EB":"Huawei","00:E0:FC":"Huawei","04:02:1F":"Huawei",
    "08:7A:4C":"Huawei","0C:37:DC":"Huawei","10:1B:54":"Huawei",
    "18:C5:8A":"Huawei","1C:8E:5C":"Huawei","20:F3:A3":"Huawei",
    "24:69:68":"Huawei","28:3C:E4":"Huawei","34:6B:D3":"Huawei",
    "3C:47:11":"Huawei","40:4D:8E":"Huawei","44:6E:E5":"Huawei",
    "48:46:FB":"Huawei","4C:1F:CC":"Huawei","54:51:1B":"Huawei",
    "5C:C3:07":"Huawei","60:DE:44":"Huawei","64:3E:8C":"Huawei",
    "68:CC:6E":"Huawei","70:72:3C":"Huawei","74:A7:8E":"Huawei",
    "78:1D:BA":"Huawei","7C:60:97":"Huawei","80:B6:86":"Huawei",
    "84:A8:E4":"Huawei","88:53:95":"Huawei","8C:34:FD":"Huawei",
    "90:67:1C":"Huawei","94:DB:DA":"Huawei","9C:74:1A":"Huawei",
    "A0:08:6F":"Huawei","A4:50:46":"Huawei","AC:85:3D":"Huawei",
    "B4:15:13":"Huawei","B8:08:CF":"Huawei","BC:25:E0":"Huawei",
    "C4:07:2F":"Huawei","C8:51:95":"Huawei","CC:96:A0":"Huawei",
    "D0:7A:B5":"Huawei","D4:6E:5C":"Huawei","D8:49:0B":"Huawei",
    "DC:D2:FC":"Huawei","E0:19:54":"Huawei","E4:68:A3":"Huawei",
    "E8:CD:2D":"Huawei","EC:38:70":"Huawei","F0:7D:68":"Huawei",
    "F4:9F:F3":"Huawei","F8:4A:BF":"Huawei","FC:48:EF":"Huawei",
    "00:1D:0F":"Xiaomi","10:2A:B3":"Xiaomi","18:59:36":"Xiaomi",
    "20:82:C0":"Xiaomi","28:6C:07":"Xiaomi","34:80:B3":"Xiaomi",
    "38:A4:ED":"Xiaomi","50:64:2B":"Xiaomi","58:44:98":"Xiaomi",
    "64:09:80":"Xiaomi","68:DF:DD":"Xiaomi","78:11:DC":"Xiaomi",
    "8C:BE:BE":"Xiaomi","A4:50:46":"Xiaomi","B0:E2:35":"Xiaomi",
    "C4:0B:CB":"Xiaomi","D4:97:0B":"Xiaomi","F4:8B:32":"Xiaomi",
    "00:1E:8C":"ASRock","00:1F:C6":"ASUS","00:23:54":"ASUS",
    "00:26:18":"ASUS","00:E0:4C":"Realtek","10:BF:48":"ASUS",
    "1C:87:2C":"ASUS","2C:4D:54":"ASUS","30:5A:3A":"ASUS",
    "38:2C:4A":"ASUS","40:16:7E":"ASUS","48:5B:39":"ASUS",
    "50:46:5D":"ASUS","54:04:A6":"ASUS","60:45:CB":"ASUS",
    "70:8B:CD":"ASUS","74:D0:2B":"ASUS","7C:10:C9":"ASUS",
    "80:65:6D":"ASUS","88:D7:F6":"ASUS","90:E6:BA":"ASUS",
    "9C:5C:8E":"ASUS","AC:9E:17":"ASUS","B0:6E:BF":"ASUS",
    "BC:EE:7B":"ASUS","D8:50:E6":"ASUS","E0:3F:49":"ASUS",
    "F8:32:E4":"ASUS","AC:84:C9":"ASUS",
    "00:0F:B5":"Netgear","00:14:6C":"Netgear","00:18:4D":"Netgear",
    "00:1B:2F":"Netgear","00:1E:2A":"Netgear","00:22:3F":"Netgear",
    "00:26:F2":"Netgear","10:0D:7F":"Netgear","20:4E:7F":"Netgear",
    "2C:B0:5D":"Netgear","30:46:9A":"Netgear","44:94:FC":"Netgear",
    "6C:B0:CE":"Netgear","84:1B:5E":"Netgear","9C:D3:6D":"Netgear",
    "A0:21:B7":"Netgear","C0:3F:0E":"Netgear","E0:91:F5":"Netgear",
    "00:17:88":"Philips Hue","EC:B5:FA":"Philips Hue",
    "00:0D:93":"Apple TV","00:1C:B3":"Apple",
    "B0:C5:54":"LG","00:1E:75":"LG","00:34:DA":"LG",
    "04:4E:AF":"LG","10:68:3F":"LG","14:C9:13":"LG",
    "1C:98:EC":"LG","20:16:B9":"LG","34:4D:F7":"LG",
    "3C:BD:3E":"LG","40:B0:FA":"LG","48:59:29":"LG",
    "50:55:27":"LG","64:99:5D":"LG","78:5D:C8":"LG",
    "88:36:6C":"LG","94:35:0A":"LG","A8:16:D0":"LG",
    "B4:E6:2A":"LG","C4:36:6C":"LG","CC:2D:83":"LG",
    "00:13:77":"Sony","00:1A:80":"Sony","00:23:F0":"Sony",
    "04:4B:ED":"Sony","0C:47:C9":"Sony","10:4F:A8":"Sony",
    "24:AB:81":"Sony","28:0D:FC":"Sony","30:17:C8":"Sony",
    "40:49:0F":"Sony","54:42:49":"Sony","70:3A:CB":"Sony",
    "7C:C7:08":"Sony","84:C7:EA":"Sony","90:C1:15":"Sony",
    "A0:E4:53":"Sony","A8:E0:73":"Sony","B0:5A:DA":"Sony",
    "C0:28:8D":"Sony","D4:1A:D1":"Sony","E0:AE:5E":"Sony",
    "EC:21:E5":"Sony","F0:BF:97":"Sony","F8:AE:DF":"Sony",
}

def mac_vendor(mac: str) -> str:
    """Return vendor name from MAC OUI, or empty string if unknown."""
    # MAC format: AA-BB-CC-DD-EE-FF or AA:BB:CC:DD:EE:FF
    clean = mac.upper().replace("-", ":").replace(".", ":")
    parts = clean.split(":")
    if len(parts) < 3:
        return ""
    oui = ":".join(parts[:3])
    return _OUI.get(oui, "")

SERVER   = os.environ.get("NS_SERVER", "http://127.0.0.1:8001")
API_KEY  = os.environ.get("NS_AGENT_KEY", "")
if len(API_KEY) < 32:
    raise RuntimeError("NS_AGENT_KEY must be set to the same secret used by the server (at least 32 characters)")
INTERVAL = float(os.environ.get("NS_INTERVAL", "5"))         # NFR-01: sampling frequency limits resource usage
NETWORK_SCAN_INTERVAL = max(30.0, float(os.environ.get("NS_NETWORK_SCAN_INTERVAL", "300")))
AGENT_ID = os.environ.get("NS_AGENT_ID", platform.node() or "agent-1")
BUFFER_MAX = 5000
H = {"X-API-Key": API_KEY}

def iso(ts=None): return datetime.fromtimestamp(ts or time.time(), timezone.utc).isoformat()

def network_snapshot():
    if os.name != "nt":
        return None
    script = r"""
$interfaces = @()
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
      Where-Object { $_.State -eq 'Alive' })
    $gateways = @{}
    foreach ($route in $routes) { $gateways[[int]$route.InterfaceIndex] = $route.NextHop }
    $routeIndices = @($gateways.Keys)
    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Where-Object { $routeIndices -contains $_.InterfaceIndex -and $_.AddressState -eq 'Preferred' -and
        $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '127.*' -and
        $_.InterfaceAlias -notmatch 'Loopback|vEthernet|VPN|TAP|TUN|Virtual|Bluetooth|WSL|Docker' })
    foreach ($address in $addresses) {
        $privateSubnet = $address.IPAddress -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'
        if (-not $privateSubnet -or $address.PrefixLength -lt 24 -or $address.PrefixLength -gt 30) {
            continue
        }
        $octets = @($address.IPAddress.Split('.') | ForEach-Object { [uint64]$_ })
        $ipNumber = ($octets[0] -shl 24) -bor ($octets[1] -shl 16) -bor
                    ($octets[2] -shl 8) -bor $octets[3]
        $hostMask = ([uint64]1 -shl (32 - $address.PrefixLength)) - 1
        $networkNumber = $ipNumber -band ([uint64]4294967295 - $hostMask)
        $broadcastNumber = $networkNumber + $hostMask
        $pingBatch = New-Object 'System.Collections.Generic.List[object]'
        for ($targetNumber = $networkNumber + 1; $targetNumber -lt $broadcastNumber; $targetNumber++) {
            if ($targetNumber -eq $ipNumber) { continue }
            $targetIp = '{0}.{1}.{2}.{3}' -f (($targetNumber -shr 24) -band 255),
                (($targetNumber -shr 16) -band 255), (($targetNumber -shr 8) -band 255),
                ($targetNumber -band 255)
            $pinger = New-Object System.Net.NetworkInformation.Ping
            $pingBatch.Add([PSCustomObject]@{
                Ping=$pinger; Task=$pinger.SendPingAsync($targetIp, 350)
            })
            if ($pingBatch.Count -ge 32) {
                $batchItems = $pingBatch.ToArray()
                try {
                    [void][System.Threading.Tasks.Task]::WaitAll(
                        [System.Threading.Tasks.Task[]]@($batchItems | ForEach-Object { $_.Task }), 700)
                } catch [System.AggregateException] {
                    # Individual hosts may reject ICMP; reachable ARP neighbors are still collected below.
                }
                foreach ($item in $batchItems) { $item.Ping.Dispose() }
                $pingBatch.Clear()
            }
        }
        if ($pingBatch.Count -gt 0) {
            $batchItems = $pingBatch.ToArray()
            try {
                [void][System.Threading.Tasks.Task]::WaitAll(
                    [System.Threading.Tasks.Task[]]@($batchItems | ForEach-Object { $_.Task }), 700)
            } catch [System.AggregateException] {
                # Individual hosts may reject ICMP; reachable ARP neighbors are still collected below.
            }
            foreach ($item in $batchItems) { $item.Ping.Dispose() }
        }
    }
    $neighbors = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $dnsNames = @{}
    # 1) DNS client cache
    $dnsRecords = @(Get-DnsClientCache -ErrorAction SilentlyContinue)
    foreach ($record in $dnsRecords) {
        if ($record.Type -eq 'A' -and $record.Data) {
            $dnsNames[[string]$record.Data] = [string]$record.Entry
        } elseif ($record.Type -eq 'PTR' -and $record.Name -match '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.in-addr\.arpa$') {
            $reverseIp = "$($Matches[4]).$($Matches[3]).$($Matches[2]).$($Matches[1])"
            $dnsNames[$reverseIp] = [string]$record.Data
        }
    }
    # 2) NetBIOS name table (nbtstat -c) — fast local cache lookup
    try {
        $nbt = nbtstat -c 2>$null
        foreach ($line in $nbt) {
            if ($line -match '^\s*(\S+)\s+<\d+>\s+\S+\s+([\d\.]+)\s') {
                $nbName = $Matches[1].Trim().ToUpper()
                $nbIp   = $Matches[2].Trim()
                if ($nbIp -and $nbName -and -not $dnsNames.ContainsKey($nbIp)) {
                    $dnsNames[$nbIp] = $nbName
                }
            }
        }
    } catch {}
    # 3) Reverse DNS lookup for neighbors not yet named (async, 1s timeout each)
    $allNeighborIps = @($neighbors | Where-Object {
        $_.LinkLayerAddress -match '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$' -and
        -not $dnsNames.ContainsKey([string]$_.IPAddress)
    } | ForEach-Object { [string]$_.IPAddress } | Select-Object -Unique)
    $rdnsTasks = @{}
    foreach ($ip in $allNeighborIps) {
        try {
            $rdnsTasks[$ip] = [System.Net.Dns]::GetHostEntryAsync($ip)
        } catch {}
    }
    foreach ($ip in $rdnsTasks.Keys) {
        try {
            $task = $rdnsTasks[$ip]
            if ($task.Wait(1000) -and $task.Result.HostName) {
                $hn = $task.Result.HostName.Split('.')[0].ToUpper()
                if ($hn -and $hn -ne $ip) { $dnsNames[$ip] = $hn }
            }
        } catch {}
    }
    foreach ($address in $addresses) {
        $clients = @($neighbors |
          Where-Object { $_.InterfaceIndex -eq $address.InterfaceIndex -and $_.IPAddress -ne $address.IPAddress -and
            $_.LinkLayerAddress -match '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$' } |
          ForEach-Object {
            [PSCustomObject]@{
              ip=$_.IPAddress; mac=$_.LinkLayerAddress; state=[string]$_.State;
              hostname=[string]$dnsNames[$_.IPAddress]
            }
          })
        $interfaces += [PSCustomObject]@{
          interface_ip=$address.IPAddress; prefix_length=[int]$address.PrefixLength;
          interface_alias=$address.InterfaceAlias; hostname=$env:COMPUTERNAME;
          gateway_ip=$gateways[[int]$address.InterfaceIndex]; clients=$clients
        }
    }
    [PSCustomObject]@{available=($interfaces.Count -gt 0); interfaces=$interfaces} |
      ConvertTo-Json -Depth 6 -Compress
    """
    result = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=20, check=True)
    payload = json.loads(result.stdout)
    if isinstance(payload.get("interfaces"), dict):
        payload["interfaces"] = [payload["interfaces"]]
    elif payload.get("interfaces") is None:
        payload["interfaces"] = []
    if not payload.get("available"):
        payload["interfaces"] = []
        return payload
    valid_interfaces = []
    for interface in payload["interfaces"]:
        try:
            own_ip = ipaddress.IPv4Address(interface["interface_ip"])
            network = ipaddress.IPv4Network(f"{own_ip}/{interface['prefix_length']}", strict=False)
        except (KeyError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            continue
        clients = interface.get("clients")
        if isinstance(clients, dict):
            clients = [clients]
        valid_clients = []
        for client in clients or []:
            try:
                address = ipaddress.IPv4Address(client["ip"])
            except (KeyError, ipaddress.AddressValueError):
                continue
            mac = str(client.get("mac", "")).upper().replace(":", "-")
            if (address not in network or address == own_ip or address.is_multicast
                    or address in (network.network_address, network.broadcast_address)
                    or not re.fullmatch(r"(?:[0-9A-F]{2}-){5}[0-9A-F]{2}", mac)
                    or int(mac[:2], 16) & 1 or mac == "00-00-00-00-00-00"
                    or str(client.get("state", "")).lower() in ("incomplete", "unreachable")):
                continue
            hostname = str(client.get("hostname", "")).strip().rstrip(".")
            if not hostname:
                hostname = mac_vendor(mac)   # fallback: vendor name from MAC OUI
            valid_clients.append({
                "ip": str(address), "mac": mac,
                "state": str(client.get("state", "Unknown"))[:32],
                "hostname": hostname[:253],
            })
        gateway_ip = interface.get("gateway_ip")
        if gateway_ip is not None:
            try:
                gateway = ipaddress.IPv4Address(gateway_ip)
            except ipaddress.AddressValueError:
                gateway = None
            if gateway not in network:
                gateway_ip = None
            else:
                gateway_ip = str(gateway)
        valid_interfaces.append({
            "interface_ip": str(own_ip), "prefix_length": network.prefixlen,
            "interface_alias": str(interface.get("interface_alias", ""))[:128],
            "hostname": str(interface.get("hostname", "")).strip().rstrip(".")[:253],
            "gateway_ip": gateway_ip,
            "clients": valid_clients[:256],
        })
    payload["interfaces"] = valid_interfaces[:32]
    payload["available"] = bool(valid_interfaces)
    return payload

class Agent:
    def __init__(self):
        self.state = "Stopped"
        self.active = {}                       # key -> dict(id, first_ts, rec)
        self.buffer = collections.OrderedDict()              # Latest state per connection during outages
        self.last_io = None
        self.traffic_sample = None

    def set_state(self, s):
        if s != self.state:
            self.state = s; print(f"[{datetime.now():%H:%M:%S}] state -> {s}")

    def beat(self):
        try:
            r = requests.post(f"{SERVER}/api/heartbeat", headers=H, timeout=5,
                              json={"agent_id": AGENT_ID, "state": self.state, "hostname": socket.gethostname()})
            r.raise_for_status(); return r.json().get("command", "start")
        except Exception:
            return None

    def proc_info(self, pid):
        if not pid: return None, None
        try:
            p = psutil.Process(pid)
            try: exe = p.exe()
            except (psutil.AccessDenied, psutil.ZombieProcess): exe = None
            return p.name(), exe
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None, None

    def io_delta(self):
        c = psutil.net_io_counters()
        cur = (c.bytes_sent, c.bytes_recv)
        d = (0, 0) if self.last_io is None else (max(0, cur[0]-self.last_io[0]), max(0, cur[1]-self.last_io[1]))
        self.last_io = cur; return d

    def enqueue(self, record):
        record_id = record["id"]
        if record_id not in self.buffer and len(self.buffer) >= BUFFER_MAX:
            self.buffer.popitem(last=False)
            print("!! Agent buffer full; discarded the oldest pending connection")
        self.buffer[record_id] = record

    def collect(self):
        """FR-01/02: metadata only, no payloads (NFR-08)."""
        self.traffic_sample = None
        try: conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            print("!! Access denied: run as Administrator"); return []
        sent, recv = self.io_delta()
        self.traffic_sample = (sent, recv)
        seen, out, now_ts = set(), [], time.time()
        for c in conns:
            if not c.raddr: continue
            if c.type == socket.SOCK_STREAM and c.status not in ("ESTABLISHED", "SYN_SENT", "SYN_RECV"): continue
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            key = (c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, proto, c.pid)
            seen.add(key)
            if key not in self.active:
                name, exe = self.proc_info(c.pid)
                rec = dict(id=str(uuid.uuid4()), src_ip=c.laddr.ip, src_port=c.laddr.port,
                           dst_ip=c.raddr.ip, dst_port=c.raddr.port, protocol=proto, status=c.status,
                           pid=c.pid, process_name=name, process_path=exe,
                           first_seen=iso(now_ts), last_seen=iso(now_ts), duration=0, bytes_sent=0, bytes_recv=0)
                self.active[key] = dict(first=now_ts, rec=rec)
            active = self.active[key]
            active["rec"].update(last_seen=iso(now_ts), status=c.status,
                                 duration=round(now_ts-active["first"], 2))
            out.append(dict(active["rec"]))
        for key in list(self.active):
            a = self.active[key]
            if key not in seen:                                 # closed -> final update with duration
                r = dict(a["rec"]); r.update(status="CLOSED", last_seen=iso(now_ts), duration=round(now_ts-a["first"], 2),
                                              bytes_sent=0, bytes_recv=0)
                out.append(r); del self.active[key]
        return out

    def flush(self):
        if not self.buffer: return True
        self.set_state("Transmitting Data")
        try:
            while self.buffer:
                batch = [self.buffer.popitem(last=False)[1] for _ in range(min(200, len(self.buffer)))]
                try:
                    r = requests.post(f"{SERVER}/api/ingest", headers=H, timeout=10,
                                      json={"agent_id": AGENT_ID, "hostname": socket.gethostname(), "records": batch})
                    r.raise_for_status()
                except Exception:
                    for record in reversed(batch):
                        self.buffer[record["id"]] = record
                        self.buffer.move_to_end(record["id"], last=False)
                    raise
            return True
        except Exception as e:
            self.set_state("Error/Connection Lost"); print("send failed:", e); return False

    def run(self):
        print(f"NetSentinel agent '{AGENT_ID}' -> {SERVER}")
        last_network_scan = 0.0
        previous_command = None
        while True:
            cmd = self.beat()
            if cmd is None and self.state != "Error/Connection Lost":
                self.set_state("Error/Connection Lost")
            if cmd == "stop":
                self.active.clear(); self.last_io = None; self.set_state("Stopped")
            elif cmd in ("start", None):
                if self.state in ("Stopped", "Error/Connection Lost") and cmd == "start":
                    self.set_state("Initializing"); psutil.net_io_counters(); time.sleep(0.5)
                if cmd == "start" or self.state == "Error/Connection Lost":
                    self.set_state("Monitoring")
                    for r in self.collect(): self.enqueue(r)
                    if self.buffer and self.flush(): self.set_state("Monitoring")
                    if self.traffic_sample is not None:
                        try:
                            sent, recv = self.traffic_sample
                            response = requests.post(
                                f"{SERVER}/api/traffic/sample", headers=H, timeout=5,
                                json={"agent_id": AGENT_ID, "bytes_sent": sent, "bytes_recv": recv})
                            response.raise_for_status()
                        except requests.RequestException as e:
                            print("traffic sample send failed:", e)
                    force_network_scan = cmd == "start" and previous_command != "start"
                    if os.name == "nt" and (force_network_scan or
                                            time.monotonic() - last_network_scan >= NETWORK_SCAN_INTERVAL):
                        last_network_scan = time.monotonic()
                        try:
                            snapshot = network_snapshot()
                            if snapshot is not None:
                                response = requests.post(
                                    f"{SERVER}/api/network/snapshot", headers=H, timeout=10, json=snapshot)
                                response.raise_for_status()
                        except (OSError, ValueError, KeyError, subprocess.SubprocessError, requests.RequestException) as e:
                            print("network scan/send failed:", e)
            if cmd is not None:
                previous_command = cmd
            time.sleep(INTERVAL)

if __name__ == "__main__":
    try: Agent().run()
    except KeyboardInterrupt: print("bye")
