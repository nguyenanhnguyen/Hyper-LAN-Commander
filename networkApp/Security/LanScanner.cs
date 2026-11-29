using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp.Security
{
    public sealed record ServiceFinding(int Port, string Service, Severity Risk, string Banner, List<string> Issues);

    public sealed class HostResult
    {
        public required IPAddress Ip { get; init; }
        public string Mac { get; set; } = "";
        public string Vendor { get; set; } = "";
        public string? HostName { get; set; }
        public int PingMs { get; set; } = -1;
        public bool IsSelf { get; set; }
        public bool IsGateway { get; set; }
        public bool PortsScanned { get; set; }
        public List<ServiceFinding> Services { get; } = new();
        public Severity MaxRisk => Services.Count == 0 ? Severity.Info : Services.Max(s => s.Risk);
    }

    public sealed record ScanProgress(string Phase, int Done, int Total);

    /// <summary>
    /// Non-intrusive LAN audit (Fing / nmap -sT -sV class):
    ///   1. ICMP sweep — also forces ARP resolution for hosts that drop ping;
    ///   2. OS ARP table — authoritative layer-2 inventory (IP, MAC, vendor);
    ///   3. TCP connect scan of commonly abused ports + service probes
    ///      (banner, HTTP Basic-over-cleartext, TLS certificate/protocol, SMBv1, Redis auth, Hyper-LAN Hello).
    /// Scope: private and link-local ranges, /24 by default (max /22); no credential guessing, no exploit payloads.
    /// </summary>
    public sealed class LanScanner
    {
        public const int MaxHosts = 1024;
        private static string P(string vi, string en) => Localization.Pick(vi, en);

        public static (uint First, uint Last) RangeFor(LocalInterface iface, bool wholeSubnet)
        {
            uint ip = Knowledge.ToUInt(iface.Address);
            int prefix = Math.Clamp(iface.PrefixLength, 0, 32);
            int effective = prefix >= 24 ? prefix : (wholeSubnet ? Math.Max(prefix, 22) : 24);
            uint mask = effective == 0 ? 0 : uint.MaxValue << (32 - effective);
            uint net = ip & mask, bcast = net | ~mask;
            return effective >= 31 ? (net, bcast) : (net + 1, bcast - 1);
        }

        public async Task<List<HostResult>> ScanAsync(LocalInterface iface, bool wholeSubnet,
            IProgress<ScanProgress> progress, Action<HostResult> onHost, CancellationToken ct)
        {
            if (!Knowledge.IsAuditable(iface.Address))
                throw new InvalidOperationException("Only private / link-local networks can be audited.");

            var (first, last) = RangeFor(iface, wholeSubnet);
            int total = (int)Math.Min(last - first + 1, MaxHosts);
            var hosts = new ConcurrentDictionary<uint, HostResult>();
            IPAddress? gateway = GatewayOf(iface);

            // ---------- 1. ICMP sweep ----------
            int done = 0;
            var sem = new SemaphoreSlim(256); // a /24 in one 600 ms wave
            var tasks = new List<Task>();
            for (uint i = 0; i < total; i++)
            {
                uint addr = first + i;
                await sem.WaitAsync(ct).ConfigureAwait(false);
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        using var ping = new Ping();
                        var reply = await ping.SendPingAsync(Knowledge.FromUInt(addr), 600).ConfigureAwait(false);
                        if (reply.Status == IPStatus.Success)
                            hosts.GetOrAdd(addr, a => new HostResult { Ip = Knowledge.FromUInt(a) }).PingMs = (int)reply.RoundtripTime;
                    }
                    catch { }
                    finally
                    {
                        sem.Release();
                        int d = Interlocked.Increment(ref done);
                        if (d % 8 == 0 || d == total) progress.Report(new ScanProgress("sweep", d, total));
                    }
                }, ct));
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();

            // ---------- 2. ARP table ----------
            await Task.Delay(300, ct).ConfigureAwait(false);
            foreach (var e in NetNative.GetArpTable())
            {
                if (!e.IsUsable || Knowledge.IsMulticastOrBroadcastMac(e.Mac)) continue;
                uint a = Knowledge.ToUInt(e.Address);
                if (a < first || a > first + (uint)total - 1) continue;
                hosts.GetOrAdd(a, x => new HostResult { Ip = Knowledge.FromUInt(x) }).Mac = e.Mac;
            }

            var me = hosts.GetOrAdd(Knowledge.ToUInt(iface.Address), _ => new HostResult { Ip = iface.Address });
            me.IsSelf = true;
            me.Mac = SelfMac(iface) ?? me.Mac;

            foreach (var h in hosts.Values)
            {
                h.Vendor = Knowledge.Vendor(h.Mac);
                h.IsGateway = gateway is not null && h.Ip.Equals(gateway);
                onHost(h);
            }

            // ---------- 3. Reverse DNS, ports, service probes ----------
            var live = hosts.Values.OrderBy(h => Knowledge.ToUInt(h.Ip)).ToList();
            int hostDone = 0;
            progress.Report(new ScanProgress("ports", 0, live.Count));
            var hostSem = new SemaphoreSlim(16);
            await Task.WhenAll(live.Select(async h =>
            {
                await hostSem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    // rDNS (LLMNR/NetBIOS fallback can take 1.5 s) overlaps the port scan instead of preceding it.
                    var dns = ReverseDnsAsync(h.Ip, ct);
                    await ScanPortsAsync(h, ct).ConfigureAwait(false);
                    h.HostName = await dns.ConfigureAwait(false);
                    h.PortsScanned = true;
                    onHost(h);
                }
                catch (OperationCanceledException) { throw; }
                catch { }
                finally
                {
                    hostSem.Release();
                    progress.Report(new ScanProgress("ports", Interlocked.Increment(ref hostDone), live.Count));
                }
            })).ConfigureAwait(false);

            return live;
        }

        private static NetworkInterface? Nic(LocalInterface iface)
        {
            try { return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Name == iface.Name); }
            catch { return null; }
        }

        private static IPAddress? GatewayOf(LocalInterface iface)
            => Nic(iface)?.GetIPProperties().GatewayAddresses.Select(g => g.Address)
                          .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);

        private static string? SelfMac(LocalInterface iface)
        {
            byte[]? b = Nic(iface)?.GetPhysicalAddress().GetAddressBytes();
            return b is { Length: 6 } ? BitConverter.ToString(b) : null;
        }

        private static async Task<string?> ReverseDnsAsync(IPAddress ip, CancellationToken ct)
        {
            try
            {
                var t = Dns.GetHostEntryAsync(ip);
                if (await Task.WhenAny(t, Task.Delay(1500, ct)).ConfigureAwait(false) != t) return null;
                return t.Result.HostName == ip.ToString() ? null : t.Result.HostName;
            }
            catch { return null; }
        }

        // ==================== Ports & probes ====================

        /// <summary>
        /// Connect timeout from the measured RTT: 4×RTT + 300 ms, 500..1200 ms. Fast LANs stop waiting on
        /// filtered ports sooner; slow Wi-Fi gets more time than a fixed value would give. No ping → 800 ms.
        /// </summary>
        internal static int ConnectTimeout(int pingMs) => pingMs < 0 ? 800 : Math.Clamp(pingMs * 4 + 300, 500, 1200);

        private static async Task ScanPortsAsync(HostResult h, CancellationToken ct)
        {
            int timeout = ConnectTimeout(h.PingMs);
            var found = new ConcurrentBag<ServiceFinding>();
            // The whole catalogue at once (~30 sockets per host) — one timeout wave instead of two.
            await Task.WhenAll(Knowledge.Ports.Select(async p =>
            {
                if (await ProbeAsync(h.Ip, p, ct, timeout).ConfigureAwait(false) is { } f) found.Add(f);
            })).ConfigureAwait(false);
            lock (h.Services)
            {
                h.Services.Clear();
                h.Services.AddRange(found.OrderBy(f => f.Port));
            }
        }

        /// <summary>Full TCP handshake (no raw sockets / admin), then a protocol-specific, read-mostly probe.</summary>
        internal static async Task<ServiceFinding?> ProbeAsync(IPAddress ip, PortInfo p, CancellationToken ct, int connectTimeoutMs = 800)
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                cts.CancelAfter(connectTimeoutMs);
                try { await client.ConnectAsync(ip, p.Port, cts.Token).ConfigureAwait(false); }
                catch { return null; }
            }

            var issues = new List<string>();
            string banner = "";
            Severity risk = p.Risk;
            try
            {
                var stream = client.GetStream();
                switch (p.Port)
                {
                    case 443 or 8443:
                        banner = await ProbeTlsAsync(stream, ip, issues).ConfigureAwait(false);
                        if (issues.Count > 0) risk = (Severity)Math.Max((int)risk, (int)Severity.Medium);
                        break;
                    case 80 or 8080 or 5000:
                        banner = await ProbeHttpAsync(stream, ip, issues).ConfigureAwait(false);
                        if (issues.Count > 0) risk = Severity.High;
                        break;
                    case 445:
                        banner = await ProbeSmb1Async(stream, issues).ConfigureAwait(false);
                        if (issues.Count > 0) risk = Severity.Critical;
                        break;
                    case 6379:
                        banner = await ProbeRedisAsync(stream, issues).ConfigureAwait(false);
                        risk = issues.Count > 0 ? Severity.Critical : Severity.Medium;
                        break;
                    case MessagingService.DefaultPort:
                        banner = await ProbeHyperLanAsync(stream).ConfigureAwait(false);
                        break;
                    default:
                        // Server-speaks-first services get the full wait; client-first ones (RDP, SQL, ...) a short one.
                        banner = await ReadBannerAsync(stream, ServerSpeaksFirst.Contains(p.Port) ? 900 : 250).ConfigureAwait(false);
                        if (banner.StartsWith("SSH-1.", StringComparison.Ordinal))
                        {
                            issues.Add(P("SSH phiên bản 1 đã bị phá về mật mã; cần nâng cấp server", "SSH protocol 1 is cryptographically broken; upgrade the server"));
                            risk = Severity.Critical;
                        }
                        break;
                }
            }
            catch { }
            return new ServiceFinding(p.Port, p.Service, risk, banner, issues);
        }

        private static readonly HashSet<int> ServerSpeaksFirst = [21, 22, 23, 25, 110, 143, 3306, 5900];

        private static async Task<string> ReadBannerAsync(NetworkStream s, int timeoutMs)
        {
            var buf = new byte[512];
            using var cts = new CancellationTokenSource(timeoutMs);
            try { return Printable(buf, await s.ReadAsync(buf, cts.Token).ConfigureAwait(false)); }
            catch { return ""; }
        }

        private static string Printable(byte[] buf, int n)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < n && sb.Length < 120; i++)
            {
                char c = (char)buf[i];
                if (c is '\r' or '\n') { if (sb.Length > 0 && sb[^1] != ' ') sb.Append(' '); }
                else if (c >= 32 && c < 127) sb.Append(c);
            }
            return sb.ToString().Trim();
        }

        private static async Task<string> ProbeHttpAsync(NetworkStream s, IPAddress ip, List<string> issues)
        {
            await s.WriteAsync(Encoding.ASCII.GetBytes($"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: HyperLAN-Audit\r\n\r\n")).ConfigureAwait(false);
            var buf = new byte[4096];
            int total = 0;
            using var cts = new CancellationTokenSource(1500);
            try
            {
                int n;
                while (total < buf.Length && (n = await s.ReadAsync(buf.AsMemory(total), cts.Token).ConfigureAwait(false)) > 0)
                    total += n;
            }
            catch { }
            string head = Encoding.ASCII.GetString(buf, 0, total);
            string status = head.Split('\n').FirstOrDefault()?.Trim() ?? "";
            string? server = head.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("Server:", StringComparison.OrdinalIgnoreCase));
            if (head.Contains("WWW-Authenticate: Basic", StringComparison.OrdinalIgnoreCase))
                issues.Add(P("Basic-Auth qua HTTP rõ — mật khẩu chỉ là base64, ai nghe lén cũng đọc được",
                             "Basic-Auth over plain HTTP — the password is base64, readable by any sniffer"));
            return string.Join("  ·  ", new[] { status, server }.Where(x => !string.IsNullOrEmpty(x)));
        }

        private static async Task<string> ProbeTlsAsync(NetworkStream s, IPAddress ip, List<string> issues)
        {
            X509Certificate2? cert = null;
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(s, leaveInnerStreamOpen: true, (_, c, _, e) =>
            {
                if (c is not null) cert = new X509Certificate2(c);
                errors = e;
                return true; // collect for analysis; nothing is trusted
            });
            using var cts = new CancellationTokenSource(2500);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = ip.ToString(),
                EnabledSslProtocols = SslProtocols.None,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            }, cts.Token).ConfigureAwait(false);

            string proto = ssl.SslProtocol switch
            {
                SslProtocols.Tls13 => "TLS 1.3",
                SslProtocols.Tls12 => "TLS 1.2",
#pragma warning disable SYSLIB0039
                SslProtocols.Tls11 => "TLS 1.1",
                SslProtocols.Tls => "TLS 1.0",
#pragma warning restore SYSLIB0039
                _ => ssl.SslProtocol.ToString(),
            };
            if (proto is "TLS 1.0" or "TLS 1.1")
                issues.Add(P($"Giao thức lỗi thời {proto}", $"Obsolete protocol {proto}"));

            string cipher = "";
            try { cipher = ssl.NegotiatedCipherSuite.ToString(); } catch { }
            if (cert is null) return $"{proto} · {cipher}";

            if (cert.NotAfter < DateTime.Now)
                issues.Add(P($"Chứng chỉ đã hết hạn từ {cert.NotAfter:yyyy-MM-dd}", $"Certificate expired on {cert.NotAfter:yyyy-MM-dd}"));
            else if (cert.NotAfter < DateTime.Now.AddDays(30))
                issues.Add(P($"Chứng chỉ sắp hết hạn ({cert.NotAfter:yyyy-MM-dd})", $"Certificate expires soon ({cert.NotAfter:yyyy-MM-dd})"));
            if (cert.Subject == cert.Issuer)
                issues.Add(P("Chứng chỉ tự ký — client không phân biệt được với kẻ MITM", "Self-signed certificate — clients cannot tell it from a MITM"));
            else if (errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
                issues.Add(P("Chuỗi chứng chỉ không tin cậy", "Untrusted certificate chain"));
            if (cert.PublicKey.Oid.FriendlyName == "RSA" && cert.PublicKey.GetRSAPublicKey()?.KeySize < 2048)
                issues.Add(P("Khóa RSA < 2048 bit", "RSA key < 2048 bits"));
            return $"{proto} · {cipher} · CN={cert.GetNameInfo(X509NameType.SimpleName, false)} · exp {cert.NotAfter:yyyy-MM-dd}";
        }

        /// <summary>
        /// nmap smb-protocols technique: offer only the SMB1 dialect "NT LM 0.12".
        /// A reply starting with \xFF"SMB" means SMBv1 is enabled (EternalBlue class); SMB1-disabled hosts drop the connection.
        /// </summary>
        private static async Task<string> ProbeSmb1Async(NetworkStream s, List<string> issues)
        {
            byte[] dialects = Encoding.ASCII.GetBytes("\u0002NT LM 0.12\0");
            var smb = new List<byte>
            {
                0xFF, (byte)'S', (byte)'M', (byte)'B', 0x72,       // SMB1 NEGOTIATE
                0, 0, 0, 0,                                        // status
                0x18, 0x01, 0x28,                                  // flags, flags2
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,                // PID high, signature, reserved
                0xFF, 0xFF, 0x2F, 0x4B, 0, 0, 0xC5, 0x5E,          // TID, PID, UID, MID
                0,                                                 // word count
                (byte)dialects.Length, 0,                          // byte count
            };
            smb.AddRange(dialects);
            byte[] packet = new byte[4 + smb.Count];
            packet[3] = (byte)smb.Count;                           // NetBIOS session header
            smb.CopyTo(packet, 4);
            await s.WriteAsync(packet).ConfigureAwait(false);

            var buf = new byte[64];
            using var cts = new CancellationTokenSource(1500);
            int n = 0;
            try { n = await s.ReadAsync(buf, cts.Token).ConfigureAwait(false); } catch { }
            if (n >= 8 && buf[4] == 0xFF && buf[5] == 'S' && buf[6] == 'M' && buf[7] == 'B')
            {
                issues.Add(P("SMBv1 đang bật: lớp lỗ hổng EternalBlue/WannaCry (MS17-010). Gỡ SMB 1.0.",
                             "SMBv1 enabled: EternalBlue/WannaCry class (MS17-010). Remove SMB 1.0."));
                return "SMBv1 dialect accepted";
            }
            return "SMBv1 refused (SMB2/3 only)";
        }

        private static async Task<string> ProbeRedisAsync(NetworkStream s, List<string> issues)
        {
            await s.WriteAsync("PING\r\n"u8.ToArray()).ConfigureAwait(false);
            string reply = await ReadBannerAsync(s, 1000).ConfigureAwait(false);
            if (reply.StartsWith("+PONG", StringComparison.Ordinal))
                issues.Add(P("Redis trả lời mà không cần mật khẩu: đọc/ghi được toàn bộ dữ liệu", "Redis answers without a password: full read/write access"));
            return reply;
        }

        /// <summary>A Hyper-LAN peer sends its public Hello on connect: name + fingerprint.</summary>
        private static async Task<string> ProbeHyperLanAsync(NetworkStream s)
        {
            var header = new byte[Protocol.HeaderSize];
            using var cts = new CancellationTokenSource(1500);
            try
            {
                await s.ReadExactlyAsync(header, cts.Token).ConfigureAwait(false);
                if (header[0] != (byte)RecordType.Hello) return "";
                int len = BitConverter.ToInt32(header, 1);
                if (len <= 0 || len > Protocol.MaxHelloSize) return "";
                var body = new byte[len];
                await s.ReadExactlyAsync(body, cts.Token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(body);
                var r = doc.RootElement;
                string name = r.GetProperty("Name").GetString() ?? "?";
                string fp = CryptoService.ComputeFingerprint(r.GetProperty("Id").GetBytesFromBase64());
                bool pq = r.TryGetProperty("Kex", out var kex) && kex.ValueKind == JsonValueKind.Array &&
                          kex.EnumerateArray().Any(e => e.GetString() == Handshake.SuiteHybrid);
                return $"Hyper-LAN v{r.GetProperty("V").GetInt32()} · {name} · {fp}{(pq ? " · PQ-hybrid" : "")}";
            }
            catch { return "Hyper-LAN?"; }
        }
    }
}
