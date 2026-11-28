using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp
{
    /// <summary>A peer seen on the LAN (signature-verified, but still only a routing hint).</summary>
    public sealed record DiscoveredPeer(Guid Instance, string Fingerprint, string Name, IPEndPoint TcpEndPoint)
    {
        public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
    }

    /// <summary>An active IPv4 interface.</summary>
    public sealed record LocalInterface(string Name, NetworkInterfaceType Type, IPAddress Address,
                                        IPAddress Mask, IPAddress? Broadcast, bool HasGateway, int Index)
    {
        public int PrefixLength => Mask.GetAddressBytes().Sum(b => System.Numerics.BitOperations.PopCount(b));
        public override string ToString() => $"{Address}/{PrefixLength}  ({Name})";
    }

    public sealed record DiscoveryOptions(int Port = DiscoveryService.DefaultPort, bool LoopbackOnly = false);

    /// <summary>
    /// Zero-configuration discovery and presence (mDNS/SSDP-inspired): Announce · Query · Reply · Bye.
    ///
    /// Principles:
    ///  • Reach every NIC: per-interface directed broadcast + multicast + limited broadcast + loopback
    ///    (Windows sends 255.255.255.255 out of a single interface only).
    ///  • Authenticated: every packet is ECDSA-signed by the identity key; the key must hash to the
    ///    claimed fingerprint. Unsigned, mismatched or forged packets are dropped and reported.
    ///  • Replay-resistant: signed timestamp, ±5 min window, strictly non-decreasing per instance.
    ///  • Still only a hint: identity is proven again by the TCP handshake.
    /// </summary>
    public sealed class DiscoveryService : IDisposable
    {
        public const int DefaultPort = 8888;
        private static readonly IPAddress MulticastGroup = IPAddress.Parse("239.255.72.67");
        private static readonly byte[] Magic = "HLC3"u8.ToArray();
        private const byte TAnnounce = 1, TQuery = 2, TReply = 3, TBye = 4;
        private static readonly TimeSpan AnnounceInterval = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan PeerTtl = TimeSpan.FromSeconds(18);
        private static readonly TimeSpan ClockWindow = TimeSpan.FromMinutes(5);
        private const int SIO_UDP_CONNRESET = -1744830452;

        internal sealed record Msg(Guid I, string F, string N, int P, long T, byte[]? K, byte[]? S);

        private readonly Guid _instance;
        private readonly CryptoService _crypto;
        private readonly string _name;
        private readonly int _tcpPort;
        private readonly DiscoveryOptions _opt;
        private readonly CancellationTokenSource _cts = new();
        private readonly ConcurrentDictionary<string, DiscoveredPeer> _peers = new();
        private readonly ConcurrentDictionary<Guid, long> _lastReplyTick = new();
        private readonly ConcurrentDictionary<Guid, long> _lastTimestamp = new();
        private readonly object _sendLock = new();
        private readonly object _tsLock = new();
        private long _lastSentTs;

        private Socket? _shared;   // :port, ReuseAddress — receives broadcast/multicast
        private Socket? _unicast;  // ephemeral — sends, receives unicast replies
        private volatile IReadOnlyList<LocalInterface> _interfaces = Array.Empty<LocalInterface>();
        private int _netChangePending;
        private long _rejected;

        public event Action<DiscoveredPeer>? PeerSeen;
        public event Action<DiscoveredPeer>? PeerLost;
        public event Action? NetworkChanged;
        /// <summary>(source, reason) — forged, unsigned or replayed discovery packet.</summary>
        public event Action<IPEndPoint, string>? SpoofRejected;

        public IReadOnlyList<LocalInterface> Interfaces => _interfaces;
        public bool ListeningOnSharedPort => _shared is not null;
        public LocalInterface? Primary => _interfaces.FirstOrDefault();
        public long RejectedPackets => Interlocked.Read(ref _rejected);
        public IReadOnlyCollection<DiscoveredPeer> Peers => _peers.Values.ToList();

        public DiscoveryService(Guid instance, CryptoService crypto, string name, int tcpPort, DiscoveryOptions? options = null)
        {
            _instance = instance;
            _crypto = crypto;
            _name = name;
            _tcpPort = tcpPort;
            _opt = options ?? new DiscoveryOptions();
        }

        public void Start()
        {
            _interfaces = _opt.LoopbackOnly ? Array.Empty<LocalInterface>() : EnumerateInterfaces();

            try
            {
                var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                s.EnableBroadcast = true;
                DisableConnReset(s);
                s.Bind(new IPEndPoint(_opt.LoopbackOnly ? IPAddress.Loopback : IPAddress.Any, _opt.Port));
                _shared = s;
                JoinMulticast();
            }
            catch (SocketException ex)
            {
                System.Diagnostics.Debug.WriteLine($"[discovery] cannot bind {_opt.Port}: {ex.Message}");
                _shared = null; // degraded: can still query and receive replies
            }

            var u = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            u.EnableBroadcast = true;
            u.MulticastLoopback = true;
            u.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 1); // never leave the LAN
            DisableConnReset(u);
            u.Bind(new IPEndPoint(_opt.LoopbackOnly ? IPAddress.Loopback : IPAddress.Any, 0));
            _unicast = u;

            if (_shared is not null) _ = Task.Run(() => ReceiveLoopAsync(_shared));
            _ = Task.Run(() => ReceiveLoopAsync(_unicast));
            _ = Task.Run(PresenceLoopAsync);

            if (!_opt.LoopbackOnly)
            {
                NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
                NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
            }
        }

        /// <summary>Ignore ICMP port-unreachable resets so one departed peer cannot stall the receive loop.</summary>
        private static void DisableConnReset(Socket s)
        {
            try { s.IOControl(SIO_UDP_CONNRESET, new byte[] { 0 }, null); } catch { }
        }

        private void JoinMulticast()
        {
            if (_shared is null) return;
            foreach (var iface in _interfaces)
            {
                try
                {
                    _shared.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                        new MulticastOption(MulticastGroup, iface.Address));
                }
                catch (SocketException) { }
            }
        }

        // ==================== Send ====================

        public async Task ScanAsync()
        {
            for (int i = 0; i < 3 && !_cts.IsCancellationRequested; i++) // UDP is lossy: repeat
            {
                Broadcast(TQuery);
                await Task.Delay(300, _cts.Token).ConfigureAwait(false);
            }
        }

        /// <summary>Freshly signed packet. Never reuse: timestamps must be monotonic per instance.</summary>
        internal byte[] BuildPacket(byte type)
        {
            long ts;
            lock (_tsLock) ts = _lastSentTs = Math.Max(_lastSentTs + 1, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            byte[] sig = _crypto.Sign(SignedBytes(type, _instance, _crypto.Fingerprint, _name, _tcpPort, ts));
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(new Msg(_instance, _crypto.Fingerprint, _name, _tcpPort, ts, _crypto.PublicKey, sig));
            byte[] pkt = new byte[Magic.Length + 1 + json.Length];
            Magic.CopyTo(pkt, 0);
            pkt[Magic.Length] = type;
            json.CopyTo(pkt, Magic.Length + 1);
            return pkt;
        }

        internal static byte[] SignedBytes(byte type, Guid i, string f, string n, int p, long t)
            => Encoding.UTF8.GetBytes($"HLC-DISC|{type}|{i}|{f}|{n}|{p}|{t}");

        private void Broadcast(byte type)
        {
            if (_unicast is null) return;
            byte[] pkt = BuildPacket(type);
            var groupEp = new IPEndPoint(MulticastGroup, _opt.Port);

            lock (_sendLock)
            {
                var sentBroadcast = new HashSet<IPAddress>();
                foreach (var iface in _interfaces)
                {
                    if (iface.Broadcast is not null && sentBroadcast.Add(iface.Broadcast))
                        TrySend(pkt, new IPEndPoint(iface.Broadcast, _opt.Port));
                    try
                    {
                        _unicast.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, iface.Address.GetAddressBytes());
                        TrySend(pkt, groupEp);
                    }
                    catch (SocketException) { }
                }
                if (!_opt.LoopbackOnly) TrySend(pkt, new IPEndPoint(IPAddress.Broadcast, _opt.Port));
                TrySend(pkt, new IPEndPoint(IPAddress.Loopback, _opt.Port));
            }
        }

        private void TrySend(byte[] pkt, IPEndPoint ep)
        {
            try { _unicast!.SendTo(pkt, ep); }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
        }

        // ==================== Receive ====================

        private async Task ReceiveLoopAsync(Socket socket)
        {
            byte[] buf = new byte[4096];
            EndPoint any = new IPEndPoint(IPAddress.Any, 0);
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    var r = await socket.ReceiveFromAsync(buf, SocketFlags.None, any, _cts.Token).ConfigureAwait(false);
                    Handle(buf.AsSpan(0, r.ReceivedBytes), (IPEndPoint)r.RemoteEndPoint);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { }
                catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[discovery] {ex.Message}"); }
            }
        }

        internal void Handle(ReadOnlySpan<byte> data, IPEndPoint from)
        {
            if (data.Length < Magic.Length + 2 || !data.StartsWith(Magic)) return; // foreign traffic: ignore silently
            byte type = data[Magic.Length];
            if (type is not (TAnnounce or TQuery or TReply or TBye)) return;
            Msg? m;
            try { m = JsonSerializer.Deserialize<Msg>(data[(Magic.Length + 1)..]); }
            catch (JsonException) { return; }
            if (m is null || m.I == Guid.Empty || m.I == _instance) return; // own echo
            if (!_packetRate.TryAcquire(from.Address)) return;             // throttle before signature verification

            string? why = Validate(type, m);
            if (why == Benign) return;
            if (why is not null)
            {
                Interlocked.Increment(ref _rejected);
                try { SpoofRejected?.Invoke(from, why); } catch { }
                return;
            }

            if (type == TBye)
            {
                if (_peers.TryGetValue(m.F, out var p) && p.Instance == m.I && _peers.TryRemove(m.F, out _))
                    Raise(PeerLost, p);
                return;
            }

            string name = TextGuard.SafeLabel(m.N, 64);
            var ep = new IPEndPoint(from.Address, m.P);

            // Sybil guard: identities are free to mint, so cap them per source address and overall.
            if (!_peers.ContainsKey(m.F) &&
                (_peers.Count >= MaxPeers || _peers.Values.Count(p => p.TcpEndPoint.Address.Equals(from.Address)) >= MaxIdentitiesPerIp))
            {
                Interlocked.Increment(ref _rejected);
                try { SpoofRejected?.Invoke(from, "too many identities from one address (Sybil flood)"); } catch { }
                return;
            }

            bool isNew = false, changed = false;
            var peer = _peers.AddOrUpdate(m.F,
                _ => { isNew = true; return new DiscoveredPeer(m.I, m.F, name, ep); },
                (_, old) =>
                {
                    if (old.Instance != m.I || !old.TcpEndPoint.Equals(ep) || old.Name != name)
                    {
                        changed = true;
                        return new DiscoveredPeer(m.I, m.F, name, ep);
                    }
                    old.LastSeenUtc = DateTime.UtcNow;
                    return old;
                });
            if (isNew || changed) Raise(PeerSeen, peer);

            if ((type == TQuery || (type == TAnnounce && isNew)) && _unicast is not null)
            {
                long now = Environment.TickCount64;
                if (now - _lastReplyTick.GetOrAdd(m.I, 0) >= 500 && _replyRate.TryAcquire(IPAddress.Any))
                {
                    _lastReplyTick[m.I] = now;
                    byte[] reply = CachedReply(now);
                    lock (_sendLock) TrySend(reply, from);
                }
            }
        }

        /// <summary>
        /// Replies are bounded globally (5/s) and a signed reply is reused for 1 s, so a query flood
        /// cannot turn this host into a reflector or monopolize the TPM. Reuse is safe: receivers
        /// treat copies up to 2 s older than the newest packet as benign duplicates.
        /// </summary>
        private byte[] CachedReply(long now)
        {
            var cached = _replyCache;
            if (cached.Packet is not null && now - cached.Tick < 1000) return cached.Packet;
            byte[] fresh = BuildPacket(TReply);
            _replyCache = (fresh, now);
            return fresh;
        }

        private (byte[]? Packet, long Tick) _replyCache;
        private readonly RateLimiter _packetRate = new(40, TimeSpan.FromSeconds(1));
        private readonly RateLimiter _replyRate = new(5, TimeSpan.FromSeconds(1));
        private const int MaxPeers = 256;
        private const int MaxIdentitiesPerIp = 4;

        /// <summary>Returns null when the packet is authentic and fresh, otherwise the rejection reason.</summary>
        private string? Validate(byte type, Msg m)
        {
            if (m.K is null || m.S is null) return "unsigned packet";
            if (string.IsNullOrEmpty(m.F) || m.F.Length > 32 || m.P is <= 0 or > 65535) return "malformed packet";
            if (m.F == _crypto.Fingerprint) return "packet claims this machine's identity";
            if (!CryptoService.IsValidIdentityKey(m.K) || CryptoService.ComputeFingerprint(m.K) != m.F)
                return $"key does not match claimed fingerprint {m.F}";

            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (Math.Abs(now - m.T) > ClockWindow.TotalMilliseconds) return "stale timestamp (replay?)";
            long last = _lastTimestamp.GetOrAdd(m.I, 0);
            if (last > 0 && m.T < last - ReorderTolerance) return "replayed packet (older timestamp)";

            if (!CryptoService.Verify(m.K, SignedBytes(type, m.I, m.F, m.N ?? "", m.P, m.T), m.S))
                return $"invalid signature for {m.F}";
            if (m.T < last) return Benign; // late copy via another interface — authentic, just out of order
            _lastTimestamp[m.I] = m.T;      // equal timestamps = same packet via another path
            return null;
        }

        private const long ReorderTolerance = 2000;
        private const string Benign = "";

        // ==================== Presence ====================

        private async Task PresenceLoopAsync()
        {
            try
            {
                Broadcast(TAnnounce); // burst on start: appear in everyone's list quickly
                await Task.Delay(400, _cts.Token).ConfigureAwait(false);
                Broadcast(TQuery);
                await Task.Delay(800, _cts.Token).ConfigureAwait(false);
                Broadcast(TAnnounce);

                var rng = new Random();
                DateTime nextAnnounce = DateTime.UtcNow + AnnounceInterval;
                while (!_cts.IsCancellationRequested)
                {
                    await Task.Delay(1000, _cts.Token).ConfigureAwait(false);
                    if (DateTime.UtcNow >= nextAnnounce)
                    {
                        Broadcast(TAnnounce);
                        nextAnnounce = DateTime.UtcNow + AnnounceInterval + TimeSpan.FromMilliseconds(rng.Next(-750, 750)); // jitter
                    }
                    foreach (var (fp, p) in _peers)
                        if (DateTime.UtcNow - p.LastSeenUtc > PeerTtl && _peers.TryRemove(fp, out var gone))
                            Raise(PeerLost, gone);
                    PruneReplayState();
                }
            }
            catch (OperationCanceledException) { }
        }

        /// <summary>Replay windows only need to outlive the ±5 min clock window; drop older state.</summary>
        private void PruneReplayState()
        {
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), tick = Environment.TickCount64;
            foreach (var (id, t) in _lastTimestamp)
                if (nowMs - t > 2 * ClockWindow.TotalMilliseconds) _lastTimestamp.TryRemove(id, out _);
            foreach (var (id, t) in _lastReplyTick)
                if (tick - t > 60_000) _lastReplyTick.TryRemove(id, out _);
        }

        // ==================== Network changes ====================

        private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
            => OnNetworkAddressChanged(sender, EventArgs.Empty);

        /// <summary>Debounced: re-enumerate interfaces, re-join multicast, re-announce.</summary>
        private void OnNetworkAddressChanged(object? sender, EventArgs e)
        {
            if (Interlocked.Exchange(ref _netChangePending, 1) == 1) return;
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(1500, _cts.Token).ConfigureAwait(false);
                    Interlocked.Exchange(ref _netChangePending, 0);
                    _interfaces = EnumerateInterfaces();
                    JoinMulticast();
                    try { NetworkChanged?.Invoke(); } catch { }
                    Broadcast(TAnnounce);
                    await Task.Delay(500, _cts.Token).ConfigureAwait(false);
                    Broadcast(TQuery);
                }
                catch (OperationCanceledException) { }
            });
        }

        public static IReadOnlyList<LocalInterface> EnumerateInterfaces()
        {
            var list = new List<LocalInterface>();
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

                    IPInterfaceProperties props;
                    try { props = ni.GetIPProperties(); } catch { continue; }
                    bool hasGw = props.GatewayAddresses.Any(g =>
                        g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
                    int index = -1;
                    try { index = props.GetIPv4Properties()?.Index ?? -1; } catch { }

                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        IPAddress mask = ua.IPv4Mask ?? IPAddress.Any;
                        IPAddress? bcast = null;
                        byte[] ip = ua.Address.GetAddressBytes(), mk = mask.GetAddressBytes();
                        if (!mask.Equals(IPAddress.Any) && !mask.Equals(IPAddress.Broadcast))
                        {
                            var b = new byte[4];
                            for (int i = 0; i < 4; i++) b[i] = (byte)(ip[i] | ~mk[i]);
                            bcast = new IPAddress(b);
                        }
                        list.Add(new LocalInterface(ni.Name, ni.NetworkInterfaceType, ua.Address, mask, bcast, hasGw, index));
                    }
                }
            }
            catch (NetworkInformationException) { }

            // Gateway first, physical before virtual, APIPA last.
            return list.OrderByDescending(i => i.HasGateway)
                       .ThenBy(i => IsVirtual(i.Name) ? 1 : 0)
                       .ThenBy(i => i.Address.ToString().StartsWith("169.254.") ? 1 : 0)
                       .ToList();
        }

        private static bool IsVirtual(string name)
        {
            string n = name.ToLowerInvariant();
            return n.Contains("vethernet") || n.Contains("virtual") || n.Contains("vmware") ||
                   n.Contains("vbox") || n.Contains("hyper-v") || n.Contains("wsl") || n.Contains("docker");
        }

        private static void Raise(Action<DiscoveredPeer>? ev, DiscoveredPeer p)
        {
            try { ev?.Invoke(p); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[discovery event] {ex}"); }
        }

        public void Dispose()
        {
            if (_cts.IsCancellationRequested) return;
            NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
            try { Broadcast(TBye); } catch { }
            _cts.Cancel();
            try { _shared?.Dispose(); } catch { }
            try { _unicast?.Dispose(); } catch { }
        }
    }
}
