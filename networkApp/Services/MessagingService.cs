using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp
{
    /// <summary>An authenticated session with a peer.</summary>
    public sealed record PeerSessionInfo(
        string Fingerprint,
        string Name,
        byte[] PublicKey,
        IPEndPoint RemoteEndPoint,
        int ListenPort,
        string SessionId,
        bool IsInitiator,
        Guid Instance,
        string Suite)
    {
        public IPEndPoint ListenEndPoint => new(RemoteEndPoint.Address, ListenPort);
        public bool PostQuantum => Suite == Handshake.SuiteHybrid;
    }

    /// <summary>Wire-level event for the Protocol Inspector.</summary>
    public sealed record FrameTrace(
        DateTime Time,
        long ConnectionId,
        string Peer,
        bool Outgoing,
        string Kind,          // Hello · KEM · Sealed · KEY · AUTH · KEYUPD · CLOSE
        PacketType? Inner,
        int WireBytes,
        ulong? Sequence,
        string CipherHex,     // first bytes on the wire — exactly what an eavesdropper sees
        string Note,
        int Aggregated = 1);

    public enum CloseReason
    {
        Closed, PeerLeft, Timeout, NetworkError, Tampered, ProtocolError, AuthFailed,
        Replaced, SelfConnection, Shutdown, IdentityMismatch, Policy,
    }

    /// <summary>No usable path to the peer. <see cref="NotSent"/> = frame never reached the wire (safe to retry).</summary>
    public sealed class PeerUnavailableException : IOException
    {
        public CloseReason Reason { get; }
        public bool NotSent { get; init; }
        public PeerUnavailableException(string message, CloseReason reason = CloseReason.NetworkError)
            : base(message) => Reason = reason;
    }

    /// <summary>
    /// Identity-keyed, end-to-end encrypted TCP transport.
    ///
    /// Principles:
    ///  • Peers are addressed by key fingerprint; addresses are hints (endpoint book + Happy Eyeballs, RFC 8305).
    ///  • One writer per connection, two priority queues: control traffic overtakes bulk (HTTP/2-style).
    ///  • Bounded bulk queue = end-to-end backpressure; handlers are awaited by the reader.
    ///  • Liveness: 3 s heartbeat + TCP keepalive; silence > 12 s closes the connection.
    ///  • Deterministic tie-break keeps exactly one connection per peer.
    ///  • Fail closed: any authentication, ordering or framing error terminates the connection.
    /// </summary>
    public sealed class MessagingService : IDisposable
    {
        public const int DefaultPort = 8889;

        private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(6);
        private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan HappyEyeballsDelay = TimeSpan.FromMilliseconds(250);
        private const int PingIntervalMs = 3000;
        private const int DeadAfterMs = 12000;
        private const int BulkQueueDepth = 8;
        private const int MaxConnections = 64;
        private const int MaxPendingPerIp = 16;
        private const int MaxTextBytes = 64 * 1024;

        private readonly CryptoService _crypto;
        private readonly string _localName;
        private readonly int _preferredPort;
        private readonly IPAddress? _bindAddress;
        private TcpListener? _listener;
        private readonly CancellationTokenSource _cts = new();

        private readonly object _sessionLock = new();
        private readonly Dictionary<string, Connection> _sessions = new();
        private readonly ConcurrentDictionary<long, Connection> _all = new();
        private readonly ConcurrentDictionary<string, EndpointBook> _books = new();
        private readonly object _dialLock = new();
        private readonly Dictionary<string, Task<Connection>> _dialing = new();
        private readonly ConcurrentDictionary<PacketType, FrameHandlerFn> _handlers = new();
        private long _nextConnId, _bytesSent, _bytesReceived, _rejected, _refused;

        public Guid InstanceId { get; } = Guid.NewGuid();
        public int ListenPort { get; private set; }
        public string LocalFingerprint => _crypto.Fingerprint;
        public long BytesSent => Interlocked.Read(ref _bytesSent);
        public long BytesReceived => Interlocked.Read(ref _bytesReceived);
        public long RejectedConnections => Interlocked.Read(ref _rejected);
        public long RefusedConnections => Interlocked.Read(ref _refused);
        public int SessionCount { get { lock (_sessionLock) return _sessions.Count; } }

        // ---------- Policy ----------
        public static bool PostQuantumAvailable => MlKem768.IsSupported;
        /// <summary>Offer/accept the hybrid ML-KEM suite (on by default when the OS supports it).</summary>
        public bool AllowPostQuantum { get; set; } = true;
        /// <summary>Refuse classical-only sessions.</summary>
        public bool RequirePostQuantum { get; set; }
        /// <summary>Zero-trust admission: return false to refuse an authenticated identity.</summary>
        public Func<string, bool>? IdentityFilter { get; set; }
        /// <summary>Rotate traffic keys after this many bytes or <see cref="KeyUpdateInterval"/>.</summary>
        internal long KeyUpdateBytes { get; set; } = 64L << 20;
        internal TimeSpan KeyUpdateInterval { get; set; } = TimeSpan.FromMinutes(10);
        /// <summary>Attack Lab only: observe the classical ECDH secret (simulated quantum adversary).</summary>
        internal Action<byte[]>? LabEcdhTap { get; set; }

        // ---------- Events (raised on background threads) ----------
        public event Action<PeerSessionInfo>? SessionEstablished;
        public event Action<string, CloseReason>? SessionLost;
        public event Action<string, int>? RttUpdated;
        public event Action<string, string>? TextReceived;
        public event Action<string, CloseReason, string>? ConnectionRejected; // endpoint, reason, detail

        public bool TraceEnabled { get; set; }
        public event Action<FrameTrace>? FrameTraced;

        /// <summary>
        /// Handler for application packet types. Awaited by the reader (backpressure); the payload
        /// is only valid during the call. Never await a send inside a handler (fire-and-forget).
        /// </summary>
        public delegate ValueTask FrameHandlerFn(string fingerprint, PacketType type, ReadOnlyMemory<byte> payload);

        public void RegisterHandler(FrameHandlerFn handler, params PacketType[] types)
        {
            foreach (var t in types) _handlers[t] = handler;
        }

        public void UnregisterHandler(params PacketType[] types)
        {
            foreach (var t in types) _handlers.TryRemove(t, out _);
        }

        /// <param name="bindAddress">null = all interfaces (dual-stack); loopback for isolated labs/tests.</param>
        public MessagingService(CryptoService crypto, string localName, int preferredPort = DefaultPort,
                                IPAddress? bindAddress = null)
        {
            _crypto = crypto;
            _localName = localName.Length > 64 ? localName[..64] : localName;
            _preferredPort = preferredPort;
            _bindAddress = bindAddress;
        }

        // =====================================================================
        //  Listener & admission control
        // =====================================================================

        public void Start()
        {
            _listener = CreateListener(_preferredPort, _bindAddress, out int port);
            ListenPort = port;
            _ = Task.Run(AcceptLoopAsync);
        }

        /// <summary>Dual-stack when possible; falls back to the next free port (discovery advertises the real one).</summary>
        private static TcpListener CreateListener(int preferred, IPAddress? bind, out int actualPort)
        {
            var candidates = (preferred == 0 ? Enumerable.Empty<int>() : Enumerable.Range(preferred, 12))
                             .Where(p => p < 65536).Append(0);
            foreach (int port in candidates)
            {
                foreach (bool dual in new[] { true, false })
                {
                    if (dual && (!Socket.OSSupportsIPv6 || bind is not null)) continue;
                    TcpListener? l = null;
                    try
                    {
                        l = bind is not null ? new TcpListener(bind, port)
                          : dual ? new TcpListener(IPAddress.IPv6Any, port) : new TcpListener(IPAddress.Any, port);
                        if (dual) l.Server.DualMode = true;
                        l.Server.ExclusiveAddressUse = true;
                        l.Start(backlog: 64);
                        actualPort = ((IPEndPoint)l.LocalEndpoint).Port;
                        return l;
                    }
                    catch (SocketException) { l?.Stop(); }
                }
            }
            throw new IOException("No TCP port available");
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    TcpClient client = await _listener!.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                    if (!AdmitConnection(client))
                    {
                        Interlocked.Increment(ref _refused);
                        client.Client.LingerState = new LingerOption(true, 0); // RST, no TIME_WAIT
                        client.Dispose();
                        continue;
                    }
                    StartConnection(client, isInitiator: false);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine($"[accept] {ex.Message}");
                    try { await Task.Delay(200, _cts.Token).ConfigureAwait(false); } catch { break; }
                }
            }
        }

        /// <summary>
        /// Admission control before any cryptographic work (each handshake costs an identity signature,
        /// ~90 ms on a TPM): 64 connections total, 32 unauthenticated overall, 16 per source IP,
        /// and at most 30 new handshakes per source IP per 10 s.
        /// </summary>
        private bool AdmitConnection(TcpClient client)
        {
            if (_all.Count >= MaxConnections) return false;
            if (client.Client.RemoteEndPoint is not IPEndPoint rep) return false;
            var ip = Normalize(rep).Address;
            var pendingAll = _all.Values.Where(c => !c.Authenticated.Task.IsCompleted).ToList();
            if (pendingAll.Count >= MaxPendingTotal) return false;
            if (pendingAll.Count(c => c.Remote.Address.Equals(ip)) >= MaxPendingPerIp) return false;
            return _handshakeRate.TryAcquire(ip);
        }

        private readonly RateLimiter _handshakeRate = new(30, TimeSpan.FromSeconds(10));
        private const int MaxPendingTotal = 32;

        // =====================================================================
        //  Endpoint book (fingerprint → known addresses)
        // =====================================================================

        private sealed class EndpointBook
        {
            private readonly Dictionary<IPEndPoint, DateTime> _eps = new();
            public void Add(IPEndPoint ep) { lock (_eps) _eps[ep] = DateTime.UtcNow; }
            public void Remove(IPEndPoint ep) { lock (_eps) _eps.Remove(ep); }
            public List<IPEndPoint> Snapshot()
            {
                lock (_eps)
                {
                    foreach (var old in _eps.Where(kv => DateTime.UtcNow - kv.Value > TimeSpan.FromHours(12))
                                            .Select(kv => kv.Key).ToList())
                        _eps.Remove(old);
                    return _eps.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).Take(6).ToList();
                }
            }
        }

        public void AddEndpoint(string fingerprint, IPEndPoint endpoint)
        {
            if (fingerprint == _crypto.Fingerprint) return;
            _books.GetOrAdd(fingerprint, _ => new EndpointBook()).Add(Normalize(endpoint));
        }

        public bool IsConnected(string fingerprint) => GetActive(fingerprint) is not null;
        public PeerSessionInfo? GetSession(string fingerprint) => GetActive(fingerprint)?.Info;
        public int GetRtt(string fingerprint) => GetActive(fingerprint)?.RttMs ?? -1;

        private Connection? GetActive(string fp)
        {
            lock (_sessionLock)
                return _sessions.TryGetValue(fp, out var c) && c.AcceptsWrites ? c : null;
        }

        // =====================================================================
        //  Send API
        // =====================================================================

        public Task SendTextAsync(string fingerprint, string text, CancellationToken ct = default)
        {
            byte[] data = Encoding.UTF8.GetBytes(text);
            if (data.Length > MaxTextBytes) throw new ArgumentException("Message too long");
            return SendAsync(fingerprint, PacketType.Text, data, ct);
        }

        /// <summary>High-priority send; completes once written to the socket. Dials if needed.</summary>
        public async Task SendAsync(string fingerprint, PacketType type, ReadOnlyMemory<byte> payload,
                                    CancellationToken ct = default)
        {
            byte[] copy = payload.ToArray();
            for (int attempt = 0; ; attempt++)
            {
                Connection conn = await GetSessionAsync(fingerprint, ct).ConfigureAwait(false);
                var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                if (!TryEnqueueHigh(conn, new OutFrame(type, copy, 0, copy.Length, false, done)))
                {
                    if (attempt < 3) continue;
                    throw new PeerUnavailableException("Session closed");
                }
                try
                {
                    await done.Task.WaitAsync(ct).ConfigureAwait(false);
                    return;
                }
                catch (PeerUnavailableException ex) when (ex.NotSent && attempt < 3 && !ct.IsCancellationRequested)
                {
                    // Never reached the wire (connection replaced) → resend without duplication.
                }
            }
        }

        /// <summary>Bulk send. Takes ownership of <paramref name="pooledBuffer"/> (ArrayPool); waits when the queue is full.</summary>
        public async ValueTask SendBulkAsync(string fingerprint, PacketType type, byte[] pooledBuffer, int count,
                                             CancellationToken ct = default)
        {
            bool owned = true;
            try
            {
                for (int attempt = 0; ; attempt++)
                {
                    Connection conn = await GetSessionAsync(fingerprint, ct).ConfigureAwait(false);
                    ct.ThrowIfCancellationRequested();
                    if (await TryEnqueueBulkAsync(conn, new OutFrame(type, pooledBuffer, 0, count, true, null)).ConfigureAwait(false))
                    {
                        owned = false;
                        return;
                    }
                    if (attempt >= 3) throw new PeerUnavailableException("Session closed");
                }
            }
            finally
            {
                if (owned) ArrayPool<byte>.Shared.Return(pooledBuffer);
            }
        }

        public async Task<PeerSessionInfo> ConnectAsync(string host, int port, CancellationToken ct = default)
        {
            IPAddress[] addrs = IPAddress.TryParse(host, out IPAddress? ip)
                ? new[] { ip }
                : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
            var eps = addrs.Where(a => a.AddressFamily == AddressFamily.InterNetwork ||
                                       (a.AddressFamily == AddressFamily.InterNetworkV6 && Socket.OSSupportsIPv6))
                           .Select(a => new IPEndPoint(a, port)).ToList();
            if (eps.Count == 0) throw new PeerUnavailableException($"Cannot resolve {host}");

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _cts.Token);
            TcpClient client = await RaceConnectAsync(eps, linked.Token).ConfigureAwait(false);
            Connection conn = StartConnection(client, isInitiator: true);
            return await conn.Authenticated.Task.WaitAsync(HandshakeTimeout, linked.Token).ConfigureAwait(false);
        }

        // =====================================================================
        //  Dialing — single-flight per peer, Happy Eyeballs across addresses
        // =====================================================================

        private async Task<Connection> GetSessionAsync(string fp, CancellationToken ct)
        {
            if (GetActive(fp) is { } active) return active;
            Task<Connection> dial;
            lock (_dialLock)
            {
                if (!_dialing.TryGetValue(fp, out dial!))
                {
                    dial = Task.Run(() => DialAsync(fp)); // registered before it can complete
                    _dialing[fp] = dial;
                }
            }
            return await dial.WaitAsync(ct).ConfigureAwait(false);
        }

        private async Task<Connection> DialAsync(string fp)
        {
            try
            {
                if (GetActive(fp) is { } active) return active;

                var book = _books.TryGetValue(fp, out var b) ? b.Snapshot() : new List<IPEndPoint>();
                if (book.Count == 0) throw new PeerUnavailableException("No known address for this peer");

                var remaining = book.ToList();
                string? mismatch = null;
                while (remaining.Count > 0)
                {
                    TcpClient client = await RaceConnectAsync(remaining, _cts.Token).ConfigureAwait(false);
                    var ep = Normalize((IPEndPoint)client.Client.RemoteEndPoint!);
                    remaining.RemoveAll(e => e.Equals(ep));

                    Connection conn = StartConnection(client, isInitiator: true);
                    PeerSessionInfo info;
                    try { info = await conn.Authenticated.Task.WaitAsync(HandshakeTimeout, _cts.Token).ConfigureAwait(false); }
                    catch (Exception) when (remaining.Count > 0) { continue; }

                    if (info.Fingerprint != fp)
                    {
                        // The address answered with another identity (reassigned IP, ARP/DNS spoofing): send nothing.
                        if (_books.TryGetValue(fp, out var bk)) bk.Remove(ep);
                        mismatch = $"{ep} = {info.Fingerprint} ({info.Name}), expected {fp}";
                        string detail = mismatch;
                        Raise(() => ConnectionRejected?.Invoke(ep.ToString(), CloseReason.IdentityMismatch, detail));
                        continue;
                    }
                    return GetActive(fp) ?? conn;
                }
                throw mismatch is not null
                    ? new PeerUnavailableException("Identity mismatch: " + mismatch, CloseReason.IdentityMismatch)
                    : new PeerUnavailableException("No address of this peer responded");
            }
            finally
            {
                lock (_dialLock) _dialing.Remove(fp);
            }
        }

        /// <summary>RFC 8305: start the next attempt every 250 ms; first TCP handshake wins, others are cancelled.</summary>
        private static async Task<TcpClient> RaceConnectAsync(IReadOnlyList<IPEndPoint> endpoints, CancellationToken ct)
        {
            using var race = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var attempts = new List<Task<TcpClient>>();
            Exception? last = null;
            for (int i = 0; i < endpoints.Count; i++)
                attempts.Add(AttemptAsync(endpoints[i], HappyEyeballsDelay * i, race.Token));

            while (attempts.Count > 0)
            {
                Task<TcpClient> done = await Task.WhenAny(attempts).ConfigureAwait(false);
                attempts.Remove(done);
                if (done.IsCompletedSuccessfully)
                {
                    race.Cancel();
                    foreach (var loser in attempts)
                        _ = loser.ContinueWith(t => { if (t.IsCompletedSuccessfully) t.Result.Dispose(); }, TaskScheduler.Default);
                    return done.Result;
                }
                last = done.Exception?.InnerException ?? last;
            }
            ct.ThrowIfCancellationRequested();
            throw new PeerUnavailableException($"Connection failed: {last?.Message}");
        }

        private static async Task<TcpClient> AttemptAsync(IPEndPoint ep, TimeSpan delay, CancellationToken ct)
        {
            if (delay > TimeSpan.Zero) await Task.Delay(delay, ct).ConfigureAwait(false);
            var client = new TcpClient(ep.AddressFamily);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(ConnectTimeout);
            try
            {
                await client.ConnectAsync(ep, timeout.Token).ConfigureAwait(false);
                return client;
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        // =====================================================================
        //  Connection
        // =====================================================================

        private readonly record struct OutFrame(PacketType Type, byte[] Buffer, int Offset, int Count,
                                                bool ReturnToPool, TaskCompletionSource? Done);

        private sealed class Connection
        {
            public required long Id { get; init; }
            public required TcpClient Client { get; init; }
            public required NetworkStream Stream { get; init; }
            public required bool IsInitiator { get; init; }
            public required IPEndPoint Remote { get; init; }
            public required byte[] MyHello { get; init; }
            public required ECDiffieHellman Ephemeral { get; init; }
            public MlKem768? Kem;              // initiator's ephemeral decapsulation key
            public byte[]? KemCiphertextOut;   // responder → initiator

            public readonly CancellationTokenSource Cts = new();
            public readonly TaskCompletionSource KeysReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public readonly TaskCompletionSource<PeerSessionInfo> Authenticated = new(TaskCreationOptions.RunContinuationsAsynchronously);

            public readonly ConcurrentQueue<OutFrame> High = new();
            public readonly ConcurrentQueue<OutFrame> Bulk = new();
            public readonly SemaphoreSlim Items = new(0);
            public readonly SemaphoreSlim BulkSlots = new(BulkQueueDepth);

            public CipherState? Tx, Rx;
            public byte[]? Transcript;
            public HelloMsg? PeerHello;
            public string? Fingerprint;
            public string Suite = Handshake.SuiteClassical;
            public PeerSessionInfo? Info;
            public Task? WriterTask;

            public long LastRxTick = Environment.TickCount64;
            public long TxSinceUpdate;
            public long LastKeyUpdateTick = Environment.TickCount64;
            public volatile int RttMs = -1;
            public volatile bool Draining;
            public int ClosedFlag;
            public CloseReason Reason = CloseReason.Closed;

            public int TxAgg, RxAgg;
            public long TxAggBytes, RxAggBytes, TxAggTick, RxAggTick;

            public bool IsClosed => Volatile.Read(ref ClosedFlag) == 1;
            public bool AcceptsWrites => !IsClosed && !Draining && Authenticated.Task.IsCompletedSuccessfully;
        }

        private Connection StartConnection(TcpClient client, bool isInitiator)
        {
            ConfigureSocket(client.Client);
            var eph = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            MlKem768? kem = isInitiator && AllowPostQuantum && MlKem768.IsSupported ? MlKem768.Generate() : null;
            var hello = new HelloMsg(Protocol.Magic, Protocol.Version, _crypto.PublicKey,
                eph.ExportSubjectPublicKeyInfo(), RandomNumberGenerator.GetBytes(Handshake.NonceSize),
                _localName, ListenPort, InstanceId, Handshake.LocalSuites(AllowPostQuantum), kem?.ExportEncapsulationKey());

            var conn = new Connection
            {
                Id = Interlocked.Increment(ref _nextConnId),
                Client = client,
                Stream = client.GetStream(),
                IsInitiator = isInitiator,
                Remote = Normalize((IPEndPoint)client.Client.RemoteEndPoint!),
                MyHello = JsonSerializer.SerializeToUtf8Bytes(hello),
                Ephemeral = eph,
                Kem = kem,
            };
            _all[conn.Id] = conn;
            _ = conn.Authenticated.Task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);

            conn.WriterTask = Task.Run(() => WriterLoopAsync(conn));
            _ = Task.Run(() => ReaderLoopAsync(conn));
            _ = Task.Run(() => HeartbeatLoopAsync(conn));
            return conn;
        }

        private static void ConfigureSocket(Socket s)
        {
            s.NoDelay = true;
            try
            {
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
                s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 3);
                s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
            }
            catch (SocketException) { }
        }

        private static IPEndPoint Normalize(IPEndPoint ep)
            => ep.Address.IsIPv4MappedToIPv6 ? new IPEndPoint(ep.Address.MapToIPv4(), ep.Port) : ep;

        // ---------------- Queues ----------------

        private static bool TryEnqueueHigh(Connection c, OutFrame f, bool allowBeforeAuth = false)
        {
            if (c.IsClosed || c.Draining || (!allowBeforeAuth && !c.Authenticated.Task.IsCompletedSuccessfully))
                return false;
            c.High.Enqueue(f);
            c.Items.Release();
            if (c.IsClosed) DrainQueues(c); // closed concurrently: never leave a frame pending
            return true;
        }

        private static async ValueTask<bool> TryEnqueueBulkAsync(Connection c, OutFrame f)
        {
            if (!c.AcceptsWrites) return false;
            try { await c.BulkSlots.WaitAsync(c.Cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return false; }
            if (!c.AcceptsWrites) { c.BulkSlots.Release(); return false; }
            c.Bulk.Enqueue(f);
            c.Items.Release();
            if (c.IsClosed) DrainQueues(c);
            return true;
        }

        private static void DrainQueues(Connection c)
        {
            var ex = new PeerUnavailableException("Connection closed", c.Reason) { NotSent = true };
            while (c.High.TryDequeue(out var f)) Fail(f, ex);
            while (c.Bulk.TryDequeue(out var f)) Fail(f, ex);

            static void Fail(OutFrame f, Exception ex)
            {
                f.Done?.TrySetException(ex);
                if (f.ReturnToPool) ArrayPool<byte>.Shared.Return(f.Buffer);
            }
        }

        // ---------------- Writer ----------------

        private async Task WriterLoopAsync(Connection c)
        {
            CancellationToken ct = c.Cts.Token;
            try
            {
                // Hello goes out immediately: both sides send concurrently (1-RTT).
                byte[] hello = new byte[Protocol.HeaderSize + c.MyHello.Length];
                Protocol.WriteHeader(hello, RecordType.Hello, c.MyHello.Length);
                c.MyHello.CopyTo(hello, Protocol.HeaderSize);
                await c.Stream.WriteAsync(hello, ct).ConfigureAwait(false);
                Interlocked.Add(ref _bytesSent, hello.Length);
                if (TraceEnabled)
                    Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), true, "Hello", null, hello.Length, null,
                        Hex(c.MyHello), $"Id={_crypto.Fingerprint} · ECDHE P-256" +
                        (c.Kem is not null ? " · ML-KEM-768 encapsulation key (1184 B)" : "") + " · public values only"));

                await c.KeysReady.Task.WaitAsync(ct).ConfigureAwait(false);

                if (c.KemCiphertextOut is { } kemCt)
                {
                    byte[] rec = new byte[Protocol.HeaderSize + kemCt.Length];
                    Protocol.WriteHeader(rec, RecordType.Kem, kemCt.Length);
                    kemCt.CopyTo(rec, Protocol.HeaderSize);
                    await c.Stream.WriteAsync(rec, ct).ConfigureAwait(false);
                    Interlocked.Add(ref _bytesSent, rec.Length);
                    if (TraceEnabled)
                        Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), true, "KEM", null, rec.Length, null,
                            Hex(kemCt), "ML-KEM-768 ciphertext (1088 B) — post-quantum share of the session secret"));
                }

                while (true)
                {
                    await c.Items.WaitAsync(ct).ConfigureAwait(false);
                    OutFrame f;
                    if (c.High.TryDequeue(out f)) { }
                    else if (c.Bulk.TryDequeue(out f)) c.BulkSlots.Release();
                    else
                    {
                        if (!c.Draining) continue;
                        await WriteSealedAsync(c, new OutFrame(PacketType.Bye, Array.Empty<byte>(), 0, 0, false, null), ct).ConfigureAwait(false);
                        try { c.Client.Client.Shutdown(SocketShutdown.Send); } catch { }
                        return;
                    }
                    await WriteSealedAsync(c, f, ct).ConfigureAwait(false);
                    await MaybeKeyUpdateAsync(c, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { Close(c, c.Draining ? CloseReason.Closed : ClassifyIo(ex)); }
            finally
            {
                DrainQueues(c);
                c.Tx?.Dispose();
            }
        }

        /// <summary>TLS 1.3-style KeyUpdate: announce under the old key, then ratchet; old key is erased.</summary>
        private async ValueTask MaybeKeyUpdateAsync(Connection c, CancellationToken ct)
        {
            bool byVolume = c.TxSinceUpdate >= KeyUpdateBytes;
            bool byTime = Environment.TickCount64 - c.LastKeyUpdateTick >= (long)KeyUpdateInterval.TotalMilliseconds;
            if (!byVolume && !byTime) return;

            await WriteSealedAsync(c, new OutFrame(PacketType.KeyUpdate, Array.Empty<byte>(), 0, 0, false, null), ct).ConfigureAwait(false);
            c.Tx!.Ratchet();
            c.TxSinceUpdate = 0;
            c.LastKeyUpdateTick = Environment.TickCount64;
            if (TraceEnabled)
                Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), true, "KEYUPD", PacketType.KeyUpdate, 0, 0, "",
                    $"Tx key ratcheted → generation {c.Tx.Generation} · previous key erased ({(byVolume ? "volume" : "time")} limit)"));
        }

        /// <summary>[S][len][AES-GCM(payload ‖ type ‖ zero padding)][tag] — sealed in place, one write.</summary>
        private async ValueTask WriteSealedAsync(Connection c, OutFrame f, CancellationToken ct)
        {
            int plainLen = Protocol.PaddedLength(f.Type, f.Count);
            int bodyLen = plainLen + Protocol.TagSize;
            int total = Protocol.HeaderSize + bodyLen;
            byte[] buf = ArrayPool<byte>.Shared.Rent(total);
            try
            {
                Protocol.WriteHeader(buf, RecordType.Sealed, bodyLen);
                f.Buffer.AsSpan(f.Offset, f.Count).CopyTo(buf.AsSpan(Protocol.HeaderSize));
                buf[Protocol.HeaderSize + f.Count] = (byte)f.Type;
                buf.AsSpan(Protocol.HeaderSize + f.Count + 1, plainLen - f.Count - 1).Clear(); // pooled buffer: clear padding
                ulong seq = c.Tx!.Counter;
                c.Tx.SealInPlace(buf.AsSpan(Protocol.HeaderSize, plainLen),
                                 buf.AsSpan(Protocol.HeaderSize + plainLen, Protocol.TagSize),
                                 buf.AsSpan(0, Protocol.HeaderSize));
                await c.Stream.WriteAsync(buf.AsMemory(0, total), ct).ConfigureAwait(false);
                Interlocked.Add(ref _bytesSent, total);
                c.TxSinceUpdate += total;
                f.Done?.TrySetResult();
                if (TraceEnabled)
                    TraceSealed(c, true, f.Type, total, seq, buf.AsSpan(Protocol.HeaderSize, Math.Min(16, bodyLen)), f.Count,
                                ref c.TxAgg, ref c.TxAggBytes, ref c.TxAggTick);
            }
            catch (Exception ex)
            {
                f.Done?.TrySetException(new PeerUnavailableException(ex.Message));
                throw;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
                if (f.ReturnToPool) ArrayPool<byte>.Shared.Return(f.Buffer);
            }
        }

        // ---------------- Reader ----------------

        private sealed class SelfConnectionException : Exception { }
        private sealed class PolicyException : Exception { public PolicyException(string m) : base(m) { } }

        private async Task ReaderLoopAsync(Connection c)
        {
            CancellationToken ct = c.Cts.Token;
            byte[] header = new byte[Protocol.HeaderSize];
            byte[] wirePreview = new byte[16];
            CloseReason reason = CloseReason.Closed;
            string? detail = null;
            try
            {
                using (var hs = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    hs.CancelAfter(HandshakeTimeout); // silent clients are dropped

                    var (type, len) = await Protocol.ReadHeaderAsync(c.Stream, header, hs.Token).ConfigureAwait(false);
                    if (type != RecordType.Hello || len > Protocol.MaxHelloSize)
                        throw new HlcProtocolException("First record must be Hello");
                    byte[] helloBytes = new byte[len];
                    await c.Stream.ReadExactlyAsync(helloBytes, hs.Token).ConfigureAwait(false);
                    Interlocked.Add(ref _bytesReceived, Protocol.HeaderSize + len);

                    var (hello, fp) = ParseHello(helloBytes);
                    bool peerHybrid = hello.Kex?.Contains(Handshake.SuiteHybrid) == true;
                    byte[]? kemCt = null, kemSecret = null;

                    if (c.IsInitiator)
                    {
                        if (hello.Kem is not null) throw new HlcProtocolException("Responder must not send a KEM key");
                        if (c.Kem is not null && peerHybrid)
                        {
                            (type, len) = await Protocol.ReadHeaderAsync(c.Stream, header, hs.Token).ConfigureAwait(false);
                            if (type != RecordType.Kem || len != MlKem768.CiphertextSize)
                                throw new HlcProtocolException("Expected ML-KEM ciphertext");
                            kemCt = new byte[len];
                            await c.Stream.ReadExactlyAsync(kemCt, hs.Token).ConfigureAwait(false);
                            Interlocked.Add(ref _bytesReceived, Protocol.HeaderSize + len);
                            kemSecret = c.Kem.Decapsulate(kemCt);
                            if (TraceEnabled)
                                Emit(new FrameTrace(DateTime.Now, c.Id, hello.Name, false, "KEM", null, Protocol.HeaderSize + len, null,
                                    Hex(kemCt), "ML-KEM-768 ciphertext (1088 B) → decapsulated · post-quantum share of the session secret"));
                        }
                    }
                    else if (hello.Kem is not null && AllowPostQuantum && MlKem768.IsSupported)
                    {
                        (kemCt, kemSecret) = MlKem768.Encapsulate(hello.Kem);
                        c.KemCiphertextOut = kemCt;
                    }

                    if (RequirePostQuantum && kemSecret is null)
                        throw new PolicyException("Peer does not support post-quantum key exchange");

                    var keys = c.IsInitiator
                        ? Handshake.Derive(c.Ephemeral, hello.Eph, c.MyHello, helloBytes, kemCt, kemSecret, LabEcdhTap)
                        : Handshake.Derive(c.Ephemeral, hello.Eph, helloBytes, c.MyHello, kemCt, kemSecret, LabEcdhTap);
                    CompleteKeyExchange(c, hello, fp, helloBytes, keys);

                    (type, len) = await Protocol.ReadHeaderAsync(c.Stream, header, hs.Token).ConfigureAwait(false);
                    if (type != RecordType.Sealed || len < 1 + Protocol.TagSize || len > Protocol.MaxHelloSize)
                        throw new HlcProtocolException("Missing Auth");
                    byte[] auth = new byte[len];
                    await c.Stream.ReadExactlyAsync(auth, hs.Token).ConfigureAwait(false);
                    Interlocked.Add(ref _bytesReceived, Protocol.HeaderSize + len);
                    string authHex = Hex(auth);
                    int plain = len - Protocol.TagSize;
                    c.Rx!.OpenInPlace(auth.AsSpan(0, plain), auth.AsSpan(plain, Protocol.TagSize), header);
                    int sigLen = Protocol.ParseInner(auth.AsSpan(0, plain), out var inner);
                    if (inner != PacketType.Auth) throw new HlcProtocolException("First sealed record must be Auth");
                    VerifyAuth(c, auth.AsSpan(0, sigLen));
                    if (TraceEnabled)
                        Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), false, "AUTH", PacketType.Auth,
                            Protocol.HeaderSize + len, 0, authHex,
                            $"ECDSA-P256 signature over transcript ✓ · key confirmation ✓ · identity {c.Fingerprint}"));
                }
                OnAuthenticated(c);

                while (true)
                {
                    var (type, len) = await Protocol.ReadHeaderAsync(c.Stream, header, ct).ConfigureAwait(false);
                    if (type != RecordType.Sealed || len < 1 + Protocol.TagSize)
                        throw new HlcProtocolException($"Unexpected record {type}");

                    byte[] buf = ArrayPool<byte>.Shared.Rent(len);
                    try
                    {
                        await c.Stream.ReadExactlyAsync(buf.AsMemory(0, len), ct).ConfigureAwait(false);
                        c.LastRxTick = Environment.TickCount64;
                        Interlocked.Add(ref _bytesReceived, Protocol.HeaderSize + len);

                        int plain = len - Protocol.TagSize;
                        ulong seq = c.Rx!.Counter;
                        bool tracing = TraceEnabled;
                        if (tracing) Buffer.BlockCopy(buf, 0, wirePreview, 0, Math.Min(16, len));
                        c.Rx.OpenInPlace(buf.AsSpan(0, plain), buf.AsSpan(plain, Protocol.TagSize), header);
                        int payloadLen = Protocol.ParseInner(buf.AsSpan(0, plain), out var inner);
                        if (tracing)
                            TraceSealed(c, false, inner, Protocol.HeaderSize + len, seq, wirePreview.AsSpan(0, Math.Min(16, len)),
                                        payloadLen, ref c.RxAgg, ref c.RxAggBytes, ref c.RxAggTick);
                        await DispatchAsync(c, inner, buf.AsMemory(0, payloadLen)).ConfigureAwait(false);
                    }
                    finally { ArrayPool<byte>.Shared.Return(buf); }
                }
            }
            catch (AuthenticationTagMismatchException) { reason = c.Info is null ? CloseReason.AuthFailed : CloseReason.Tampered; }
            catch (CryptographicException) { reason = c.Info is null ? CloseReason.AuthFailed : CloseReason.Tampered; }
            catch (SelfConnectionException) { reason = CloseReason.SelfConnection; }
            catch (PolicyException ex) { reason = CloseReason.Policy; detail = ex.Message; }
            catch (HlcProtocolException) { reason = CloseReason.ProtocolError; }
            catch (JsonException) { reason = CloseReason.ProtocolError; }
            catch (EndOfStreamException) { reason = c.Draining ? CloseReason.PeerLeft : CloseReason.Closed; }
            catch (OperationCanceledException)
            {
                reason = c.IsClosed ? c.Reason : (c.Info is null ? CloseReason.Timeout : CloseReason.Closed);
            }
            catch (Exception ex) { reason = ClassifyIo(ex); }
            finally
            {
                Close(c, reason, detail);
                c.Rx?.Dispose();
            }
        }

        private (HelloMsg Hello, string Fingerprint) ParseHello(byte[] helloBytes)
        {
            var h = JsonSerializer.Deserialize<HelloMsg>(helloBytes) ?? throw new HlcProtocolException("Empty Hello");
            if (h.P != Protocol.Magic || h.V != Protocol.Version)
                throw new HlcProtocolException($"Unsupported protocol {h.P} v{h.V}");
            if (h.Id is null || h.Eph is null || h.Nonce is null || h.Nonce.Length != Handshake.NonceSize ||
                h.Id.Length > 512 || h.Eph.Length > 512 || h.Port is <= 0 or > 65535 ||
                (h.Kem is not null && h.Kem.Length != MlKem768.EncapsulationKeySize))
                throw new HlcProtocolException("Malformed Hello");
            if (!CryptoService.IsValidIdentityKey(h.Id)) throw new CryptographicException("Invalid identity key");

            string fp = CryptoService.ComputeFingerprint(h.Id);
            if (fp == _crypto.Fingerprint) throw new SelfConnectionException();
            string name = TextGuard.SafeLabel(h.Name, 64);
            return (h with { Name = name.Length == 0 ? "(unnamed)" : name }, fp);
        }

        private void CompleteKeyExchange(Connection c, HelloMsg h, string fp, byte[] helloBytes, Handshake.Keys keys)
        {
            c.Ephemeral.Dispose(); // forward secrecy: ephemeral secrets die with the handshake
            c.Kem?.Dispose();
            c.Kem = null;

            c.Tx = new CipherState(c.IsInitiator ? keys.InitiatorToResponder : keys.ResponderToInitiator);
            c.Rx = new CipherState(c.IsInitiator ? keys.ResponderToInitiator : keys.InitiatorToResponder);
            c.Transcript = keys.Transcript;
            c.PeerHello = h;
            c.Fingerprint = fp;
            c.Suite = keys.Suite;

            if (TraceEnabled)
            {
                Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), false, "Hello", null,
                    Protocol.HeaderSize + helloBytes.Length, null, Hex(helloBytes),
                    $"Peer Hello · Id={fp} · suites {string.Join(", ", h.Kex ?? Array.Empty<string>())}" +
                    (h.Kem is not null ? " · ML-KEM-768 key" : "")));
                Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), false, "KEY", null, 0, null, Hex(keys.Transcript),
                    keys.Suite == Handshake.SuiteHybrid
                        ? "HYBRID: ECDHE(P-256) ‖ ML-KEM-768 → HKDF-SHA256(salt = transcript) → k_i2r, k_r2i · ephemeral keys destroyed"
                        : "CLASSICAL: ECDHE(P-256) → HKDF-SHA256(salt = transcript) → k_i2r, k_r2i · ephemeral key destroyed"));
            }

            // Release the writer first so the KEM ciphertext leaves before we sign: both peers then sign in
            // parallel (a TPM signature costs ~90 ms). Auth is still the first sealed record — nothing else can
            // be queued before authentication.
            c.KeysReady.TrySetResult();
            byte[] sig = _crypto.Sign(Handshake.AuthData(keys.Transcript, c.IsInitiator));
            TryEnqueueHigh(c, new OutFrame(PacketType.Auth, sig, 0, sig.Length, false, null), allowBeforeAuth: true);
        }

        private static void VerifyAuth(Connection c, ReadOnlySpan<byte> signature)
        {
            byte[] expected = Handshake.AuthData(c.Transcript!, asInitiator: !c.IsInitiator);
            if (!CryptoService.Verify(c.PeerHello!.Id, expected, signature))
                throw new CryptographicException("Auth signature invalid");
        }

        private void OnAuthenticated(Connection c)
        {
            var h = c.PeerHello!;
            if (IdentityFilter is { } allow && !allow(c.Fingerprint!))
                throw new PolicyException($"Identity {c.Fingerprint} is not on the allowlist (lockdown)");

            var info = new PeerSessionInfo(c.Fingerprint!, h.Name, h.Id, c.Remote, h.Port,
                                           Convert.ToHexString(c.Transcript!, 0, 6), c.IsInitiator, h.Instance, c.Suite);
            c.Info = info;
            c.LastRxTick = Environment.TickCount64;

            Connection? loser = null;
            bool becameActive;
            lock (_sessionLock)
            {
                if (_sessions.TryGetValue(info.Fingerprint, out var existing) && existing != c && !existing.IsClosed)
                {
                    if (PreferNew(existing, c)) { _sessions[info.Fingerprint] = c; loser = existing; becameActive = true; }
                    else { loser = c; becameActive = false; }
                }
                else
                {
                    _sessions[info.Fingerprint] = c;
                    becameActive = true;
                }
            }

            AddEndpoint(info.Fingerprint, info.ListenEndPoint);
            c.Authenticated.TrySetResult(info);
            if (loser is not null) BeginGracefulClose(loser, CloseReason.Replaced);
            if (becameActive) Raise(() => SessionEstablished?.Invoke(info));
        }

        /// <summary>Deterministic on both sides: keep the connection initiated by the lower fingerprint; same initiator → newer wins.</summary>
        private bool PreferNew(Connection existing, Connection candidate)
        {
            string InitiatorOf(Connection x) => x.IsInitiator ? _crypto.Fingerprint : x.Fingerprint!;
            string a = InitiatorOf(existing), b = InitiatorOf(candidate);
            return a == b || string.CompareOrdinal(b, a) < 0;
        }

        private ValueTask DispatchAsync(Connection c, PacketType type, ReadOnlyMemory<byte> payload)
        {
            string fp = c.Fingerprint!;
            switch (type)
            {
                case PacketType.Ping:
                    if (payload.Length == 8) // echo only well-formed probes; never await writes here
                        TryEnqueueHigh(c, new OutFrame(PacketType.Pong, payload.ToArray(), 0, 8, false, null));
                    return ValueTask.CompletedTask;

                case PacketType.Pong:
                    if (payload.Length == 8)
                    {
                        long sent = BinaryPrimitives.ReadInt64LittleEndian(payload.Span);
                        int rtt = (int)Math.Clamp(Environment.TickCount64 - sent, 0, 60_000);
                        c.RttMs = rtt;
                        if (GetActive(fp) == c) Raise(() => RttUpdated?.Invoke(fp, rtt));
                    }
                    return ValueTask.CompletedTask;

                case PacketType.KeyUpdate:
                    c.Rx!.Ratchet();
                    if (TraceEnabled)
                        Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), false, "KEYUPD", PacketType.KeyUpdate, 0, 0, "",
                            $"Rx key ratcheted → generation {c.Rx.Generation} · previous key erased"));
                    return ValueTask.CompletedTask;

                case PacketType.Bye:
                    BeginGracefulClose(c, CloseReason.PeerLeft);
                    return ValueTask.CompletedTask;

                case PacketType.Auth:
                    throw new HlcProtocolException("Duplicate Auth");

                case PacketType.Text:
                    if (payload.Length > MaxTextBytes) throw new HlcProtocolException("Oversized text message");
                    string text = Encoding.UTF8.GetString(payload.Span);
                    Raise(() => TextReceived?.Invoke(fp, text));
                    return ValueTask.CompletedTask;

                default:
                    return InvokeHandlerAsync(fp, type, payload);
            }
        }

        private async ValueTask InvokeHandlerAsync(string fp, PacketType type, ReadOnlyMemory<byte> payload)
        {
            if (!_handlers.TryGetValue(type, out var handler)) return;
            try { await handler(fp, type, payload).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Application faults must not tear down the transport.
                System.Diagnostics.Debug.WriteLine($"[handler] {type}: {ex}");
            }
        }

        // ---------------- Heartbeat ----------------

        private async Task HeartbeatLoopAsync(Connection c)
        {
            CancellationToken ct = c.Cts.Token;
            try
            {
                await c.Authenticated.Task.WaitAsync(ct).ConfigureAwait(false);
                byte[] ping = new byte[8];
                while (!ct.IsCancellationRequested)
                {
                    BinaryPrimitives.WriteInt64LittleEndian(ping, Environment.TickCount64);
                    TryEnqueueHigh(c, new OutFrame(PacketType.Ping, (byte[])ping.Clone(), 0, 8, false, null));
                    await Task.Delay(PingIntervalMs, ct).ConfigureAwait(false);
                    if (Environment.TickCount64 - Volatile.Read(ref c.LastRxTick) > DeadAfterMs)
                    {
                        Close(c, CloseReason.Timeout);
                        return;
                    }
                }
            }
            catch { }
        }

        // ---------------- Close ----------------

        /// <summary>Flush queue → Bye → FIN; the reader drains the peer's remaining data.</summary>
        private void BeginGracefulClose(Connection c, CloseReason reason)
        {
            if (c.IsClosed || c.Draining) return;
            c.Reason = reason;
            c.Draining = true;
            DetachSession(c, reason);
            c.Items.Release();
            _ = Task.Delay(4000).ContinueWith(_ => Close(c, reason), TaskScheduler.Default);
        }

        private void Close(Connection c, CloseReason reason, string? detail = null)
        {
            if (Interlocked.Exchange(ref c.ClosedFlag, 1) == 1) return;
            if (!c.Draining) c.Reason = reason;
            try { c.Cts.Cancel(); } catch { }
            try { c.Client.Dispose(); } catch { }
            try { c.Ephemeral.Dispose(); } catch { }
            try { c.Kem?.Dispose(); } catch { }
            DrainQueues(c);
            _all.TryRemove(c.Id, out _);
            DetachSession(c, c.Reason);

            if (TraceEnabled)
                Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), false, "CLOSE", null, 0, null, "", $"Connection closed: {c.Reason}"));

            if (!c.Authenticated.Task.IsCompleted)
            {
                string why = detail ?? DescribeReject(c.Reason);
                c.Authenticated.TrySetException(new PeerUnavailableException(why, c.Reason));
                if (c.Reason is CloseReason.Tampered or CloseReason.AuthFailed or CloseReason.ProtocolError
                             or CloseReason.SelfConnection or CloseReason.Timeout or CloseReason.Policy)
                {
                    Interlocked.Increment(ref _rejected);
                    Raise(() => ConnectionRejected?.Invoke(c.Remote.ToString(), c.Reason, why));
                }
            }
            else if (c.Reason == CloseReason.Tampered)
            {
                Interlocked.Increment(ref _rejected);
            }
        }

        private void DetachSession(Connection c, CloseReason reason)
        {
            if (c.Fingerprint is null) return;
            bool lost = false;
            lock (_sessionLock)
            {
                if (_sessions.TryGetValue(c.Fingerprint, out var cur) && cur == c)
                {
                    _sessions.Remove(c.Fingerprint);
                    lost = true;
                }
            }
            if (lost && reason != CloseReason.Replaced)
            {
                string fp = c.Fingerprint;
                Raise(() => SessionLost?.Invoke(fp, reason));
            }
        }

        private static string DescribeReject(CloseReason r) => r switch
        {
            CloseReason.SelfConnection => "This is the local machine",
            CloseReason.AuthFailed => "Handshake authentication failed",
            CloseReason.Tampered => "Record modified in transit",
            CloseReason.ProtocolError => "Protocol violation",
            CloseReason.Timeout => "Handshake timeout",
            CloseReason.Policy => "Rejected by security policy",
            _ => "Connection closed",
        };

        private static CloseReason ClassifyIo(Exception ex) => ex switch
        {
            AuthenticationTagMismatchException => CloseReason.Tampered,
            HlcProtocolException => CloseReason.ProtocolError,
            EndOfStreamException => CloseReason.Closed,
            _ => CloseReason.NetworkError,
        };

        // ---------------- Inspector ----------------

        private static string PeerLabel(Connection c) => c.Info?.Name ?? c.PeerHello?.Name ?? c.Remote.ToString();
        private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b[..Math.Min(16, b.Length)]);

        private void Emit(FrameTrace t)
        {
            try { FrameTraced?.Invoke(t); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[trace] {ex.Message}"); }
        }

        /// <summary>Bulk records are aggregated (≤ 4 rows/s per direction) to keep the UI responsive.</summary>
        private void TraceSealed(Connection c, bool outgoing, PacketType inner, int wire, ulong seq,
                                 ReadOnlySpan<byte> cipherPreview, int payloadLen,
                                 ref int agg, ref long aggBytes, ref long aggTick)
        {
            if (inner is PacketType.FileChunk or PacketType.LinkProbe)
            {
                agg++;
                aggBytes += wire;
                long now = Environment.TickCount64;
                if (now - aggTick < 250) return;
                aggTick = now;
                int n = agg; long b = aggBytes;
                agg = 0; aggBytes = 0;
                Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), outgoing, "Sealed", inner, (int)Math.Min(b, int.MaxValue),
                    seq, Convert.ToHexString(cipherPreview), $"{n} bulk records · {b / 1024} KB · key {KeyGen(c, outgoing)}", n));
                return;
            }
            string what = inner switch
            {
                PacketType.Ping => "heartbeat ping",
                PacketType.Pong => "heartbeat pong",
                PacketType.Text => "chat message",
                PacketType.Bye => "graceful close",
                PacketType.KeyUpdate => "key update announcement",
                _ => inner.ToString(),
            };
            Emit(new FrameTrace(DateTime.Now, c.Id, PeerLabel(c), outgoing, "Sealed", inner, wire, seq,
                Convert.ToHexString(cipherPreview), $"{what} · {payloadLen} B padded to {wire - Protocol.HeaderSize - Protocol.TagSize} B · key {KeyGen(c, outgoing)}"));
        }

        private static string KeyGen(Connection c, bool outgoing) => $"g{(outgoing ? c.Tx?.Generation : c.Rx?.Generation) ?? 0}";

        private static void Raise(Action a)
        {
            try { a(); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[event] {ex}"); }
        }

        /// <summary>Tests only: drop every connection abruptly (simulates a cable pull).</summary>
        internal void DebugKillConnections()
        {
            foreach (var c in _all.Values) Close(c, CloseReason.NetworkError);
        }

        public void Dispose()
        {
            if (_cts.IsCancellationRequested) return;
            var writers = new List<Task>();
            foreach (var c in _all.Values)
            {
                if (c.Authenticated.Task.IsCompletedSuccessfully)
                {
                    BeginGracefulClose(c, CloseReason.Shutdown); // peers see us leave instantly
                    if (c.WriterTask is not null) writers.Add(c.WriterTask);
                }
            }
            try { Task.WhenAll(writers).Wait(TimeSpan.FromMilliseconds(400)); } catch { }

            _cts.Cancel();
            try { _listener?.Stop(); } catch { }
            foreach (var c in _all.Values) Close(c, CloseReason.Shutdown);
        }
    }
}
