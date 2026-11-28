using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp.Security
{
    /// <summary>
    /// Canary ports (Thinkst Canary / OpenCanary idea): decoy listeners on services attackers probe
    /// first. No legitimate client ever connects, so every touch is a high-signal alert.
    /// Principles: zero false positives by design; never serve data; skip ports already in use;
    /// ignore this machine's own addresses (our LAN audit scans ourselves).
    /// </summary>
    public sealed class CanaryService : IDisposable
    {
        public static readonly int[] DefaultPorts = { 21, 23, 1433, 2323, 3306, 5900, 6379, 9200 };

        private readonly SecurityLog _log;
        private readonly List<TcpListener> _listeners = new();
        private CancellationTokenSource? _cts;

        public IReadOnlyList<int> ActivePorts => _listeners.Select(l => ((IPEndPoint)l.LocalEndpoint).Port).ToList();
        public int Hits => Volatile.Read(ref _hits);
        private int _hits;

        public CanaryService(SecurityLog log) => _log = log;

        public void Start(IEnumerable<int>? ports = null)
        {
            Stop();
            _cts = new CancellationTokenSource();
            foreach (int port in ports ?? DefaultPorts)
            {
                var l = new TcpListener(IPAddress.Any, port);
                try
                {
                    l.Server.ExclusiveAddressUse = true;
                    l.Start();
                    _listeners.Add(l);
                    _ = Task.Run(() => AcceptLoop(l, port, _cts.Token));
                }
                catch (SocketException) { l.Stop(); } // in use by a real service — leave it alone
            }
        }

        private async Task AcceptLoop(TcpListener l, int port, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient c;
                try { c = await l.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
                catch { return; }
                _ = Task.Run(async () =>
                {
                    using (c)
                    {
                        var from = (IPEndPoint)c.Client.RemoteEndPoint!;
                        var ip = from.Address.IsIPv4MappedToIPv6 ? from.Address.MapToIPv4() : from.Address;
                        if (IsLocal(ip)) return;

                        string firstBytes = "";
                        try
                        {
                            var buf = new byte[256];
                            using var t = new CancellationTokenSource(1500);
                            int n = await c.GetStream().ReadAsync(buf, t.Token).ConfigureAwait(false);
                            firstBytes = Printable(buf, n);
                        }
                        catch { }

                        Interlocked.Increment(ref _hits);
                        var info = Knowledge.Describe(port);
                        _log.Add(Severity.High, SecurityCategory.Lan,
                            Localization.Pick($"Cổng mồi {port} ({info.Service}) bị chạm bởi {ip}", $"Canary port {port} ({info.Service}) touched by {ip}"),
                            Localization.Pick(
                                $"Không dịch vụ hợp lệ nào dùng cổng này — dấu hiệu quét cổng hoặc di chuyển ngang (lateral movement).{(firstBytes.Length > 0 ? $" Dữ liệu đầu: \"{firstBytes}\"" : "")}",
                                $"No legitimate service uses this port — sign of a port scan or lateral movement.{(firstBytes.Length > 0 ? $" First bytes: \"{firstBytes}\"" : "")}"),
                            dedupeKey: $"canary:{ip}:{port}", dedupeWindow: TimeSpan.FromMinutes(2));
                    }
                }, ct);
            }
        }

        private static bool IsLocal(IPAddress ip)
        {
            if (IPAddress.IsLoopback(ip)) return true;
            try
            {
                return NetworkInterface.GetAllNetworkInterfaces()
                    .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                    .Any(a => a.Address.Equals(ip));
            }
            catch { return false; }
        }

        private static string Printable(byte[] b, int n)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < n && sb.Length < 60; i++) sb.Append(b[i] is >= 32 and < 127 ? (char)b[i] : '.');
            return sb.ToString();
        }

        public void Stop()
        {
            _cts?.Cancel();
            foreach (var l in _listeners) { try { l.Stop(); } catch { } }
            _listeners.Clear();
        }

        public void Dispose() => Stop();
    }
}
