using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp.Security
{
    /// <summary>
    /// Passive LAN IDS (arpwatch / XArp class), every 4 s, no elevation.
    /// Detects: gateway MAC change (ARP spoofing), a foreign MAC claiming the gateway IP
    /// (arpspoof/Bettercap signature), proxy ARP (client isolation), IP ownership changes,
    /// new devices, gateway/DNS changes (rogue DHCP, DNS hijack).
    /// Principle: baseline first, then alert on deviation — never on a single snapshot.
    /// </summary>
    public sealed class ThreatMonitor : IDisposable
    {
        private readonly SecurityLog _log;
        private readonly CancellationTokenSource _cts = new();
        private readonly Dictionary<string, string> _ipToMac = new();     // ip → mac (baseline)
        private readonly HashSet<string> _knownMacs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _gatewayMac = new();  // gatewayIp → latest MAC
        private readonly Dictionary<string, string> _firstGatewayMac = new(); // gatewayIp → mac (baseline)
        private string _netSignature = "";
        private bool _baselined;

        public int ScanCount { get; private set; }
        public int DeviceCount { get; private set; }
        public string GatewayInfo { get; private set; } = "";
        public event Action? Updated;

        public ThreatMonitor(SecurityLog log) => _log = log;

        public void Start() => _ = Task.Run(LoopAsync);

        private async Task LoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try { Tick(); }
                catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[ThreatMonitor] {ex.Message}"); }
                try { await Task.Delay(4000, _cts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        /// <summary>One sweep (also callable on demand).</summary>
        public void Tick()
        {
            lock (_tickLock) TickLocked();
        }

        private readonly object _tickLock = new();

        private void TickLocked()
        {
            var (gateways, dns) = ReadNetworkConfig();
            CheckNetworkConfig(gateways, dns);

            var table = NetNative.GetArpTable()
                .Where(e => e.IsUsable && !Knowledge.IsMulticastOrBroadcastMac(e.Mac) && Knowledge.IsAuditable(e.Address))
                .GroupBy(e => e.Address.ToString()).Select(g => g.First()).ToList();

            // ----- 1. Gateway MAC -----
            var gwInfo = new List<string>();
            foreach (var gw in gateways)
            {
                string ip = gw.ToString();
                var entry = table.FirstOrDefault(e => e.Address.Equals(gw));
                if (entry is null) continue;
                gwInfo.Add($"{ip} → {entry.Mac}");
                if (_gatewayMac.TryGetValue(ip, out var oldMac) && !oldMac.Equals(entry.Mac, StringComparison.OrdinalIgnoreCase))
                {
                    _log.Add(Severity.Critical, SecurityCategory.Arp,
                        Localization.Pick("MAC của gateway THAY ĐỔI — nghi ARP spoofing", "Gateway MAC CHANGED — possible ARP spoofing"),
                        Localization.Pick(
                            $"Router {ip}: {oldMac} → {entry.Mac}. Nếu không vừa thay router, có thể ai đó đang chặn giữa bạn và Internet (MITM). Kiểm tra bằng `arp -a`, ngắt mạng nếu nghi ngờ.",
                            $"Router {ip}: {oldMac} → {entry.Mac}. Unless the router was replaced, someone may be intercepting your traffic (MITM). Verify with `arp -a`; disconnect if in doubt."),
                        dedupeKey: $"gwmac:{ip}:{entry.Mac}");
                }
                _gatewayMac[ip] = entry.Mac;
                _firstGatewayMac.TryAdd(ip, entry.Mac);
            }
            GatewayInfo = string.Join(", ", gwInfo);

            // ----- 2. One MAC answering for the gateway and other IPs -----
            // Proxy ARP (client isolation) keeps the BASELINE gateway MAC; poisoning shows a DIFFERENT one.
            foreach (var g in table.GroupBy(e => e.Mac, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1))
            {
                var ips = g.Select(e => e.Address).ToList();
                var gwIp = ips.FirstOrDefault(ip => gateways.Any(gw => gw.Equals(ip)));
                if (gwIp is null || !_baselined) continue; // no gateway involved (VMs/aliases) or no baseline yet
                string others = string.Join(", ", ips.Where(ip => !ip.Equals(gwIp)));
                _firstGatewayMac.TryGetValue(gwIp.ToString(), out string? first);
                bool stableGatewayMac = first is not null && first.Equals(g.Key, StringComparison.OrdinalIgnoreCase);

                if (stableGatewayMac)
                    _log.Add(Severity.Info, SecurityCategory.Arp,
                        Localization.Pick("Router dùng Proxy ARP (Wi-Fi cô lập client)", "Router uses Proxy ARP (Wi-Fi client isolation)"),
                        Localization.Pick(
                            $"MAC gateway {g.Key} trả lời thay cho {others}. Mạng này chặn các máy nói chuyện trực tiếp với nhau — Hyper-LAN giữa hai máy có thể không kết nối được (không phải lỗi app). MAC gateway ổn định từ đầu → không có dấu hiệu bị đầu độc.",
                            $"Gateway MAC {g.Key} answers for {others}. This network isolates clients from each other — Hyper-LAN between two machines may not connect (not an app bug). Gateway MAC has been stable → no sign of poisoning."),
                        dedupeKey: $"proxyarp:{g.Key}", dedupeWindow: TimeSpan.FromHours(12));
                else
                    _log.Add(Severity.High, SecurityCategory.Arp,
                        Localization.Pick("Một MAC lạ nhận cả IP gateway lẫn IP khác — nghi ARP poisoning", "A foreign MAC claims the gateway IP and other IPs — suspected ARP poisoning"),
                        Localization.Pick(
                            $"{g.Key} ↔ {gwIp} (gateway), {others}. MAC này KHÁC MAC gateway ban đầu ({first ?? "?"}) — đúng chữ ký của arpspoof/Bettercap.",
                            $"{g.Key} ↔ {gwIp} (gateway), {others}. This MAC DIFFERS from the original gateway MAC ({first ?? "?"}) — the signature of arpspoof/Bettercap."),
                        dedupeKey: $"multi:{g.Key}");
            }

            // ----- 3. IP ownership change / 4. new device -----
            foreach (var e in table)
            {
                string ip = e.Address.ToString();
                bool isGw = gateways.Any(gw => gw.Equals(e.Address));
                if (_ipToMac.TryGetValue(ip, out var prev) && !prev.Equals(e.Mac, StringComparison.OrdinalIgnoreCase) && !isGw)
                {
                    _log.Add(Severity.Medium, SecurityCategory.Arp,
                        Localization.Pick("Địa chỉ IP đổi chủ (MAC khác)", "IP address changed owner (different MAC)"),
                        $"{ip}: {prev} → {e.Mac}", dedupeKey: $"ipmac:{ip}:{e.Mac}");
                }
                _ipToMac[ip] = e.Mac;

                if (_knownMacs.Add(e.Mac) && _baselined)
                {
                    string vendor = Knowledge.Vendor(e.Mac);
                    _log.Add(Severity.Info, SecurityCategory.Lan,
                        Localization.Pick("Thiết bị mới xuất hiện trong mạng", "New device joined the network"),
                        $"{ip} · {e.Mac}{(vendor.Length > 0 ? " · " + vendor : "")}", dedupeKey: $"new:{e.Mac}");
                }
            }

            DeviceCount = table.Count;
            ScanCount++;
            _baselined = true;
            try { Updated?.Invoke(); } catch { }
        }

        private void CheckNetworkConfig(List<IPAddress> gateways, List<string> dns)
        {
            string sig = $"gw={string.Join(",", gateways.Select(g => g.ToString()).OrderBy(x => x))};dns={string.Join(",", dns.Distinct().OrderBy(x => x))}";
            if (_baselined && sig != _netSignature)
            {
                _log.Add(Severity.Medium, SecurityCategory.Network,
                    Localization.Pick("Gateway / DNS server của máy thay đổi", "This machine's gateway / DNS servers changed"),
                    Localization.Pick(
                        $"Trước: {_netSignature}\nNay: {sig}\nBình thường nếu bạn vừa đổi mạng. Nếu không: nghi DHCP giả (rogue DHCP) hoặc malware đổi DNS.",
                        $"Before: {_netSignature}\nNow: {sig}\nNormal if you just switched networks. Otherwise: possible rogue DHCP or DNS-hijacking malware."),
                    dedupeKey: "netcfg:" + sig);
                // Real network change: rebuild the ARP baseline instead of raising a storm of false alerts
                _gatewayMac.Clear();
                _firstGatewayMac.Clear();
                _ipToMac.Clear();
            }
            _netSignature = sig;
        }

        /// <summary>Gateways and DNS servers of all live NICs from a single enumeration (it runs every 4 s).</summary>
        private static (List<IPAddress> Gateways, List<string> Dns) ReadNetworkConfig()
        {
            var gateways = new List<IPAddress>();
            var dns = new List<string>();
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var props = ni.GetIPProperties();
                    foreach (var g in props.GatewayAddresses)
                        if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any) && !gateways.Contains(g.Address))
                            gateways.Add(g.Address);
                    foreach (var a in props.DnsAddresses)
                        if (a.AddressFamily == AddressFamily.InterNetwork) dns.Add(a.ToString());
                }
            }
            catch { }
            return (gateways, dns);
        }

        public void Dispose() => _cts.Cancel();
    }
}
