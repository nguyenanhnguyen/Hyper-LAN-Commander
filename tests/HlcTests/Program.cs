// =============================================================================
//  Hyper-LAN Commander — integration test runner (real sockets, real crypto)
//
//    dotnet run --project tests/HlcTests                 # protocol / transfer suite
//    dotnet run --project tests/HlcTests -- resume       # only tests whose name contains "resume"
//    dotnet run --project tests/HlcTests -- security     # Attack Lab + host audit + ARP + link test
//    dotnet run --project tests/HlcTests -- bench        # performance baselines
//
//  Messaging nodes bind to 127.0.0.1 on ephemeral ports; the discovery test uses a random
//  private UDP port. Identities are throw-away, created under %TEMP% and deleted at the end.
// =============================================================================
using System.IO;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using networkApp;

if (args.Contains("security")) return await SecurityTests.RunAsync();
if (args.Contains("bench")) return await Benchmarks.RunAsync();
bool only(string n) => args.Length == 0 || args.Any(a => n.Contains(a, StringComparison.OrdinalIgnoreCase));
string root = Path.Combine(Path.GetTempPath(), "hlc-tests-" + Environment.ProcessId);
Directory.CreateDirectory(root);
int failures = 0;

async Task Run(string name, Func<Task> body, int timeoutSec = 90)
{
    if (!only(name)) return;
    var sw = Stopwatch.StartNew();
    try
    {
        var t = body();
        if (await Task.WhenAny(t, Task.Delay(TimeSpan.FromSeconds(timeoutSec))) != t)
            throw new TimeoutException($"test timed out after {timeoutSec}s");
        await t;
        Console.WriteLine($"PASS  {name}  ({sw.ElapsedMilliseconds} ms)");
    }
    catch (Exception ex)
    {
        failures++;
        Console.WriteLine($"FAIL  {name}: {ex}");
    }
}

void Assert(bool cond, string msg) { if (!cond) throw new Exception("Assert: " + msg); }

Node MakeNode(string name, bool allowPq = true) => new(Path.Combine(root, name), name, allowPq);

string MakeFile(string name, long size)
{
    string p = Path.Combine(root, name);
    using var fs = File.Create(p);
    var buf = new byte[1 << 20];
    long left = size;
    while (left > 0)
    {
        RandomNumberGenerator.Fill(buf);
        int n = (int)Math.Min(buf.Length, left);
        fs.Write(buf, 0, n);
        left -= n;
    }
    return p;
}

string Sha(string path) { using var f = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(f)); }

// ---------------------------------------------------------------------------
await Run("Identity: legacy v1 ECDH key migrates with SAME fingerprint, DPAPI reload stable", async () =>
{
    string dir = Path.Combine(root, "legacy");
    Directory.CreateDirectory(dir);
    using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    File.WriteAllBytes(Path.Combine(dir, "identity.key"), ecdh.ExportPkcs8PrivateKey());
    string expected = CryptoService.ComputeFingerprint(ecdh.ExportSubjectPublicKeyInfo());

    using var c1 = new CryptoService(dir);
    Assert(c1.Fingerprint == expected, $"fp {c1.Fingerprint} != {expected}");
    byte[] raw = File.ReadAllBytes(Path.Combine(dir, "identity.key"));
    Assert(raw.AsSpan().StartsWith("HLCK2"u8), "file not upgraded to DPAPI format");
    using var c2 = new CryptoService(dir);
    Assert(c2.Fingerprint == expected, "fingerprint changed after reload");
    byte[] data = "hello"u8.ToArray();
    Assert(CryptoService.Verify(c2.PublicKey, data, c1.Sign(data)), "signature does not verify");
    await Task.CompletedTask;
});

await Run("Safety number is symmetric and differs per pair", async () =>
{
    using var a = new CryptoService(Path.Combine(root, "sa"));
    using var b = new CryptoService(Path.Combine(root, "sb"));
    using var c = new CryptoService(Path.Combine(root, "sc"));
    string ab = CryptoService.SafetyNumber(a.PublicKey, b.PublicKey);
    Assert(ab == CryptoService.SafetyNumber(b.PublicKey, a.PublicKey), "not symmetric");
    Assert(ab != CryptoService.SafetyNumber(a.PublicKey, c.PublicKey), "collision");
    Console.WriteLine("      safety: " + ab.Replace("\n", " | "));
    await Task.CompletedTask;
});

await Run("Sanitize hostile file names", async () =>
{
    Assert(FileTransferService.SanitizeFileName(@"..\..\Windows\evil.exe") == "evil.exe", "traversal \\");
    Assert(FileTransferService.SanitizeFileName("../../etc/passwd") == "passwd", "traversal /");
    Assert(FileTransferService.SanitizeFileName("CON.txt") == "_CON.txt", "dos device");
    Assert(FileTransferService.SanitizeFileName("a<b>c?.txt") == "a_b_c_.txt", "invalid chars");
    Assert(FileTransferService.SanitizeFileName("   ") == "unnamed", "empty");
    await Task.CompletedTask;
});

await Run("Privacy mode masks addresses, MACs, IDs and names without touching other text", async () =>
{
    void Eq(string input, string expected)
    {
        string got = Privacy.Mask(input);
        Assert(got == expected, $"'{input}' → '{got}', expected '{expected}'");
    }
    string sample = "192.0.2.10:18889 1A2B-3C4D-5E6F-7A8B";
    Assert(Privacy.Mask(sample) == sample, "masking while privacy mode is off");

    Privacy.SetAliasKeyForTests(new byte[32]);
    Privacy.Set(true);
    try
    {
        var alias = new System.Text.RegularExpressions.Regex(@"^(IP|MAC|ID)-[0-9A-F]{4}$");
        string M(string s) => Privacy.Mask(s);

        // Every address becomes an alias with no part of the real value; loopback and ports included.
        foreach (string ip in new[] { "198.51.100.1", "192.0.2.226", "203.0.113.5", "127.0.0.1", "::1", "2001:db8::5e6f:7a8b" })
            Assert(alias.IsMatch(M(ip)) && M(ip).StartsWith("IP-"), $"'{ip}' → '{M(ip)}'");
        Eq("198.51.100.1:18889", M("198.51.100.1") + ":•••••");
        Eq("[2001:db8::1]:8889", "[" + M("2001:db8::1") + "]:•••••");
        Eq("answers for 192.0.2.226, 198.51.100.47.", $"answers for {M("192.0.2.226")}, {M("198.51.100.47")}.");
        Eq("(203.0.113.5)", $"({M("203.0.113.5")})");
        Assert(M("2001:db8::5e6f:7a8b%12") == M("2001:db8::5e6f:7a8b"), "zone index changes the alias");
        Assert(M("192.0.2.1") == M("192.0.2.1") && M("192.0.2.1") != M("192.0.2.2"), "aliases must be stable and distinct");

        // MACs: whole value, vendor part included; both separator styles map to one alias.
        Assert(M("00-00-5E-00-53-01").StartsWith("MAC-") && M("00-00-5E-00-53-01") == M("00:00:5e:00:53:01"), "MAC alias");
        // Fingerprints: the short and full forms of one identity share an alias.
        Assert(M("1A2B-3C4D-5E6F-7A8B") == M("1A2B-3C4D") && M("1A2B-3C4D").StartsWith("ID-"), "fingerprint alias");
        Assert(M("9C0D-E1F2") != M("1A2B-3C4D"), "different identities share an alias");
        Assert(Privacy.SafetyNumber("12345 67890 13579") == "••••• ••••• •••••", "safety number");
        Assert(Privacy.SessionId("B39C28C599CE") == "••••••", "session id");

        // Values that belong to no one, and look-alikes, stay as they are.
        foreach (string keep in new[] { "0.0.0.0", "OS 10.0.22631.1", "08:34:39.880",
                                        "7DDC1264-7E4D-4F74-BBC0-D191987C8D0F", "AES-256-GCM", "2026-11-30", "TCP :18889" })
            Eq(keep, keep);

        // Aliases are keyed: another session key gives unrelated labels, so screenshots cannot be linked.
        string before = M("192.0.2.1");
        Privacy.SetAliasKeyForTests(Enumerable.Repeat((byte)7, 32).ToArray());
        Assert(M("192.0.2.1") != before, "aliases do not change with the session key");

        Privacy.RegisterNetworkName("Home-WiFi 5G");
        Privacy.RegisterDeviceName("Alice-Laptop");
        Eq("Wi-Fi: Home-WiFi 5G · WPA3", "Wi-Fi: •••••• · WPA3");
        Eq("Session with Alice-Laptop", "Session with Alice-Laptop"); // device names are opt-in
        AppSettings.Current.HideDeviceNames = true;
        Eq("Session with Alice-Laptop", "Session with A••••");
        Assert(Privacy.Name("Bob") == "B••••", "short name");

        // Exported report: the whole document goes through the same filter.
        var ev = new networkApp.Security.SecurityEvent(DateTime.Now, networkApp.Security.Severity.High, networkApp.Security.SecurityCategory.Arp,
                                                       "Gateway MAC changed", "192.0.2.1 → 00-00-5E-00-53-01");
        string report = networkApp.Security.ReportExporter.Export(Path.Combine(root, "report"), "Alice-Laptop", "1A2B-3C4D-5E6F-7A8B",
            null, Array.Empty<networkApp.Security.HostResult>(), Array.Empty<networkApp.Security.LabResult>(), new[] { ev }, Privacy.Mask);
        string html = File.ReadAllText(report);
        foreach (string leak in new[] { "192.0.2.1", "00-53-01", "3C4D-5E6F", "Alice-Laptop" })
            Assert(!html.Contains(leak), $"report leaks '{leak}'");
    }
    finally
    {
        AppSettings.Current.HideDeviceNames = false;
        Privacy.Set(false);
    }
    await Task.CompletedTask;
});

// ---------------------------------------------------------------------------
await Run("Handshake + bidirectional encrypted chat + RTT", async () =>
{
    using var a = MakeNode("A1"); using var b = MakeNode("B1");
    a.Know(b);
    await a.Msg.SendTextAsync(b.Fp, "xin chào 👋");
    var (from, text) = await b.NextText();
    Assert(from == a.Fp && text == "xin chào 👋", "wrong text/sender");
    await b.Msg.SendTextAsync(a.Fp, "pong"); // B knows no endpoint: must reuse the existing session
    Assert((await a.NextText()).Text == "pong", "reply");
    Assert(a.Msg.SessionCount == 1 && b.Msg.SessionCount == 1, "session count");
    var sa = a.Msg.GetSession(b.Fp)!; var sb = b.Msg.GetSession(a.Fp)!;
    Assert(sa.SessionId == sb.SessionId, "session id must match on both sides");
    int rtt = await a.WaitRtt(b.Fp);
    Console.WriteLine($"      session {sa.SessionId}, RTT {rtt} ms");
});

await Run("Simultaneous connect from both sides converges to ONE session, no message lost", async () =>
{
    using var a = MakeNode("A2"); using var b = MakeNode("B2");
    a.Know(b); b.Know(a);
    var sends = new List<Task>();
    for (int i = 0; i < 20; i++)
    {
        sends.Add(a.Msg.SendTextAsync(b.Fp, "a" + i));
        sends.Add(b.Msg.SendTextAsync(a.Fp, "b" + i));
    }
    await Task.WhenAll(sends);
    var gotA = new HashSet<string>(); var gotB = new HashSet<string>();
    for (int i = 0; i < 20; i++) { gotB.Add((await b.NextText()).Text); gotA.Add((await a.NextText()).Text); }
    Assert(gotA.Count == 20 && gotB.Count == 20, "missing messages");
    await Task.Delay(1500);
    Assert(a.Msg.SessionCount == 1 && b.Msg.SessionCount == 1, $"sessions {a.Msg.SessionCount}/{b.Msg.SessionCount}");
    Assert(a.Msg.GetSession(b.Fp)!.SessionId == b.Msg.GetSession(a.Fp)!.SessionId, "both sides must keep the SAME connection");
});

await Run("Self-connection is detected", async () =>
{
    using var a = MakeNode("A3");
    try { await a.Msg.ConnectAsync("127.0.0.1", a.Port); throw new Exception("should have failed"); }
    catch (PeerUnavailableException ex) { Assert(ex.Reason == CloseReason.SelfConnection, "reason " + ex.Reason); }
});

await Run("Garbage / silent clients are dropped, service stays healthy", async () =>
{
    using var a = MakeNode("A4"); using var b = MakeNode("B4");
    using (var junk = new TcpClient())
    {
        await junk.ConnectAsync(IPAddress.Loopback, a.Port);
        await junk.GetStream().WriteAsync(new byte[] { 0x01, 0xFF, 0xFF, 0xFF, 0x7F, 1, 2, 3 });
        var buf = new byte[4096];
        var s = junk.GetStream();
        try { int n; do { n = await s.ReadAsync(buf).AsTask().WaitAsync(TimeSpan.FromSeconds(5)); } while (n > 0); } // Hello, then EOF
        catch (IOException) { /* RST: server đóng khi còn dữ liệu chưa đọc — cũng là bị đá */ }
    }
    using var silent = new TcpClient();
    await silent.ConnectAsync(IPAddress.Loopback, a.Port);
    b.Know(a);
    await b.Msg.SendTextAsync(a.Fp, "still alive?");
    Assert((await a.NextText()).Text == "still alive?", "service broken");
    var sw = Stopwatch.StartNew();
    var sbuf = new byte[4096];
    int r; do { r = await silent.GetStream().ReadAsync(sbuf).AsTask().WaitAsync(TimeSpan.FromSeconds(10)); } while (r > 0);
    Console.WriteLine($"      silent client dropped after {sw.ElapsedMilliseconds} ms (handshake deadline)");
});

// ---------------------------------------------------------------------------
await Run("File 96 MB: consent → transfer → SHA-256 verified on both ends", async () =>
{
    using var a = MakeNode("A5"); using var b = MakeNode("B5");
    a.Know(b);
    b.AutoAccept = true;
    string src = MakeFile("big.bin", 96L << 20);
    var sw = Stopwatch.StartNew();
    Guid id = a.Files.StartSend(b.Fp, src);
    var sendDone = await a.WaitFinal(id);
    var recvDone = await b.WaitFinal(id);
    Assert(sendDone.State == TransferState.Completed, "sender " + sendDone.State + " " + sendDone.Detail);
    Assert(recvDone.State == TransferState.Completed, "receiver " + recvDone.State);
    Assert(Sha(recvDone.LocalPath!) == Sha(src), "content differs");
    Assert(sendDone.Detail == recvDone.Detail, "hash reported differs");
    Console.WriteLine($"      {96.0 / sw.Elapsed.TotalSeconds:0} MB/s over loopback (AES-256-GCM + SHA-256 + disk)");
});

await Run("Chat stays responsive during a bulk transfer (priority queues)", async () =>
{
    using var a = MakeNode("A6"); using var b = MakeNode("B6");
    a.Know(b); b.AutoAccept = true;
    string src = MakeFile("prio.bin", 160L << 20);
    Guid id = a.Files.StartSend(b.Fp, src);
    await b.WaitState(id, TransferState.Transferring);
    await Task.Delay(300);
    var lat = new List<long>();
    for (int i = 0; i < 5; i++)
    {
        var sw = Stopwatch.StartNew();
        await a.Msg.SendTextAsync(b.Fp, "ping" + i);
        await b.NextText();
        lat.Add(sw.ElapsedMilliseconds);
    }
    var done = await b.WaitFinal(id);
    Assert(done.State == TransferState.Completed, "transfer " + done.State);
    Console.WriteLine($"      chat latency during transfer: {string.Join(", ", lat)} ms");
    Assert(lat.Max() < 1000, "chat starved by bulk transfer");
});

await Run("Connection killed mid-transfer → sender reconnects and RESUMES automatically", async () =>
{
    using var a = MakeNode("A7"); using var b = MakeNode("B7");
    a.Know(b); b.AutoAccept = true;
    string src = MakeFile("resume.bin", 200L << 20);
    Guid id = a.Files.StartSend(b.Fp, src);
    await b.WaitProgress(id, 0.3);
    a.Msg.DebugKillConnections(); // simulate a link drop (RST)
    b.Msg.DebugKillConnections();
    var r = await b.WaitFinal(id, 120);
    var s = await a.WaitFinal(id, 30);
    Assert(r.State == TransferState.Completed && s.State == TransferState.Completed, $"states {s.State}/{r.State} {s.Detail}");
    Assert(s.Reconnects + r.Reconnects >= 1, "no reconnect happened?");
    Assert(Sha(r.LocalPath!) == Sha(src), "content differs after resume");
    Assert(b.Seen(id).Any(x => x.State == TransferState.Paused) || a.Seen(id).Any(x => x.State == TransferState.Reconnecting),
           "never saw paused/reconnecting");
    Console.WriteLine($"      reconnects sender={s.Reconnects} receiver={r.Reconnects}; receiver states: " +
                      string.Join(" > ", b.Seen(id).Select(x => x.State).Where((x, i) => i == 0 || b.Seen(id).ElementAt(i - 1).State != x)));
});

await Run("Receiver-side drop only (sender unaware) → resync, completes quickly", async () =>
{
    using var a = MakeNode("A7b"); using var b = MakeNode("B7b");
    a.Know(b); b.AutoAccept = true;
    string src = MakeFile("resume2.bin", 160L << 20);
    Guid id = a.Files.StartSend(b.Fp, src);
    await b.WaitProgress(id, 0.25);
    var sw = Stopwatch.StartNew();
    b.Msg.DebugKillConnections();
    await Task.Delay(200);
    await b.WaitProgress(id, 0.6);
    b.Msg.DebugKillConnections(); // second drop
    var r = await b.WaitFinal(id, 60);
    Assert(r.State == TransferState.Completed, "state " + r.State);
    Assert(Sha(r.LocalPath!) == Sha(src), "content differs");
    Console.WriteLine($"      2 drops, finished {sw.ElapsedMilliseconds} ms after first drop");
    Assert(sw.ElapsedSeconds() < 20, "too slow to recover");
});

await Run("Partial file of a DIFFERENT version is not appended (content-keyed .part)", async () =>
{
    using var a = MakeNode("A8"); using var b = MakeNode("B8");
    a.Know(b); b.AutoAccept = true;
    string src = MakeFile("ver.bin", 256L << 20);
    Guid id1 = a.Files.StartSend(b.Fp, src);
    await b.WaitProgress(id1, 0.15);
    b.Files.Cancel(id1);
    await a.WaitFinal(id1);
    // change content, keep name and size
    await Task.Delay(50);
    using (var fs = new FileStream(src, FileMode.Open)) { fs.Position = 10; fs.Write(new byte[] { 1, 2, 3, 4, 5 }); }
    File.SetLastWriteTimeUtc(src, DateTime.UtcNow.AddMinutes(1));
    Guid id2 = a.Files.StartSend(b.Fp, src);
    var r = await b.WaitFinal(id2);
    Assert(r.State == TransferState.Completed, "state " + r.State);
    Assert(r.ResumedFrom == 0, "must NOT resume from a different version, resumed from " + r.ResumedFrom);
    Assert(Sha(r.LocalPath!) == Sha(src), "content differs");
});

await Run("Cancel then resend same file → resumes from the partial data", async () =>
{
    using var a = MakeNode("A9"); using var b = MakeNode("B9");
    a.Know(b); b.AutoAccept = true;
    string src = MakeFile("again.bin", 256L << 20);
    Guid id1 = a.Files.StartSend(b.Fp, src);
    await b.WaitProgress(id1, 0.2);
    a.Files.Cancel(id1);
    var c = await b.WaitFinal(id1);
    Assert(c.State == TransferState.Canceled, "receiver should see cancel, got " + c.State);
    Guid id2 = a.Files.StartSend(b.Fp, src);
    var r = await b.WaitFinal(id2);
    Assert(r.State == TransferState.Completed, "state " + r.State);
    Assert(r.ResumedFrom > 0, "expected resume");
    Assert(Sha(r.LocalPath!) == Sha(src), "content differs");
    Console.WriteLine($"      resumed from {r.ResumedFrom * 100 / r.Size}%");
});

await Run("Decline → sender sees Rejected; nobody writes data", async () =>
{
    using var a = MakeNode("A10"); using var b = MakeNode("B10");
    a.Know(b); b.AutoReject = true;
    string src = MakeFile("no.bin", 1 << 20);
    Guid id = a.Files.StartSend(b.Fp, src);
    var s = await a.WaitFinal(id);
    Assert(s.State == TransferState.Rejected, "state " + s.State);
    Assert(!Directory.EnumerateFiles(b.Files.SaveFolder, "no.bin*").Any(), "data landed on disk without consent");
});

await Run("Tampering proxy flips ONE byte → fail-closed, then direct reconnect completes the transfer", async () =>
{
    using var a = MakeNode("A11"); using var b = MakeNode("B11");
    using var proxy = new TamperProxy(b.Port, flipAfterBytes: 3_000_000);
    a.Msg.AddEndpoint(b.Fp, new IPEndPoint(IPAddress.Loopback, proxy.Port));
    b.AutoAccept = true;
    var lost = new ConcurrentQueue<CloseReason>();
    b.Msg.SessionLost += (_, r) => lost.Enqueue(r);
    string src = MakeFile("tamper.bin", 32L << 20);
    Guid id = a.Files.StartSend(b.Fp, src);
    var r = await b.WaitFinal(id, 90);
    Assert(lost.Contains(CloseReason.Tampered), "tampering not detected: " + string.Join(",", lost));
    Assert(r.State == TransferState.Completed, "state " + r.State);
    Assert(Sha(r.LocalPath!) == Sha(src), "corrupted content accepted!");
    Console.WriteLine($"      proxy flipped a byte at offset {proxy.FlippedAt}; receiver closed: {string.Join(",", lost)}");
});

await Run("Graceful shutdown → peer sees PeerLeft immediately (Bye), not after timeout", async () =>
{
    using var a = MakeNode("A12"); var b = MakeNode("B12");
    a.Know(b);
    await a.Msg.SendTextAsync(b.Fp, "hi");
    await b.NextText();
    var tcs = new TaskCompletionSource<CloseReason>();
    a.Msg.SessionLost += (_, r) => tcs.TrySetResult(r);
    var sw = Stopwatch.StartNew();
    b.Dispose();
    var reason = await tcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
    Console.WriteLine($"      lost after {sw.ElapsedMilliseconds} ms, reason {reason}");
    Assert(reason == CloseReason.PeerLeft, "reason " + reason);
});

// ---------------------------------------------------------------------------
await Run("Discovery: signed announce/reply over real UDP (multi-NIC), Bye, forged packet rejected", async () =>
{
    var ifs = DiscoveryService.EnumerateInterfaces();
    Console.WriteLine("      interfaces: " + (ifs.Count == 0 ? "(none)" : string.Join(" | ", ifs)));
    using var k1 = new CryptoService(Path.Combine(root, "dk1"));
    using var k2 = new CryptoService(Path.Combine(root, "dk2"));
    var opts = new DiscoveryOptions(Port: 47000 + Random.Shared.Next(0, 2000)); // private port: never disturbs a running app
    using var d1 = new DiscoveryService(Guid.NewGuid(), k1, "disc-1", 40001, opts);
    using var d2 = new DiscoveryService(Guid.NewGuid(), k2, "disc-2", 40002, opts);
    var seen1 = new TaskCompletionSource<DiscoveredPeer>(); var seen2 = new TaskCompletionSource<DiscoveredPeer>();
    d1.PeerSeen += p => { if (p.Fingerprint == k2.Fingerprint) seen1.TrySetResult(p); };
    d2.PeerSeen += p => { if (p.Fingerprint == k1.Fingerprint) seen2.TrySetResult(p); };
    var lost = new TaskCompletionSource<DiscoveredPeer>();
    d1.PeerLost += p => lost.TrySetResult(p);
    var spoof = new TaskCompletionSource<string>();
    d1.SpoofRejected += (_, why) => spoof.TrySetResult(why);
    var sw = Stopwatch.StartNew();
    d1.Start(); d2.Start();
    var p1 = await seen1.Task.WaitAsync(TimeSpan.FromSeconds(8));
    var p2 = await seen2.Task.WaitAsync(TimeSpan.FromSeconds(8));
    Console.WriteLine($"      mutual discovery in {sw.ElapsedMilliseconds} ms: {p1.TcpEndPoint} / {p2.TcpEndPoint}");
    Assert(p1.TcpEndPoint.Port == 40002 && p2.TcpEndPoint.Port == 40001, "tcp port not carried");

    // Unsigned packet claiming disc-2's identity, sent over real UDP
    byte[] json = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { I = Guid.NewGuid(), F = k2.Fingerprint, N = "evil", P = 6666, T = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
    byte[] pkt = new byte[5 + json.Length]; "HLC3"u8.CopyTo(pkt); pkt[4] = 1; json.CopyTo(pkt, 5);
    using (var u = new UdpClient()) await u.SendAsync(pkt, new IPEndPoint(IPAddress.Loopback, opts.Port));
    Console.WriteLine("      forged packet: " + await spoof.Task.WaitAsync(TimeSpan.FromSeconds(3)));

    sw.Restart();
    d2.Dispose();
    await lost.Task.WaitAsync(TimeSpan.FromSeconds(5));
    Console.WriteLine($"      Bye → PeerLost in {sw.ElapsedMilliseconds} ms");
});

// ---------------------------------------------------------------------------
await Run("Post-quantum: hybrid suite negotiated; classical fallback; RequirePostQuantum refuses fallback", async () =>
{
    Console.WriteLine($"      ML-KEM available: {MessagingService.PostQuantumAvailable}");
    using var a = MakeNode("PQa"); using var b = MakeNode("PQb");
    a.Know(b);
    await a.Msg.SendTextAsync(b.Fp, "pq");
    await b.NextText();
    string suite = a.Msg.GetSession(b.Fp)!.Suite;
    Assert(b.Msg.GetSession(a.Fp)!.Suite == suite, "both sides must agree on the suite");
    if (MessagingService.PostQuantumAvailable) Assert(suite == "SecP256r1MLKEM768", "expected hybrid, got " + suite);

    using var c = MakeNode("PQc", allowPq: false);
    c.Know(b);
    await c.Msg.SendTextAsync(b.Fp, "classic");
    await b.NextText();
    Assert(c.Msg.GetSession(b.Fp)!.Suite == "SecP256r1", "fallback must be classical");

    if (MessagingService.PostQuantumAvailable)
    {
        using var strict = MakeNode("PQs");
        strict.Msg.RequirePostQuantum = true;
        using var legacy = MakeNode("PQl", allowPq: false);
        legacy.Know(strict);
        try { await legacy.Msg.SendTextAsync(strict.Fp, "x"); } catch { }
        await Task.Delay(500);
        Assert(strict.Texts.Count == 0 && strict.Msg.SessionCount == 0, "strict node accepted a classical session");
    }
    Console.WriteLine($"      negotiated: {suite}; legacy peer: SecP256r1; strict policy refused legacy");
});

await Run("KeyUpdate: 96 MB transfer across many key ratchets stays intact", async () =>
{
    using var a = MakeNode("KUa"); using var b = MakeNode("KUb");
    a.Msg.KeyUpdateBytes = 4L << 20;   // ratchet every 4 MB
    b.Msg.KeyUpdateBytes = 4L << 20;
    int updates = 0;
    b.Msg.TraceEnabled = true;
    b.Msg.FrameTraced += t => { if (t.Kind == "KEYUPD" && !t.Outgoing) Interlocked.Increment(ref updates); };
    a.Know(b); b.AutoAccept = true;
    string src = MakeFile("ku.bin", 96L << 20);
    Guid id = a.Files.StartSend(b.Fp, src);
    var r = await b.WaitFinal(id);
    Assert(r.State == TransferState.Completed && Sha(r.LocalPath!) == Sha(src), "transfer corrupted across key updates");
    Assert(updates >= 20, $"expected ≥20 key updates, saw {updates}");
    Console.WriteLine($"      {updates} receiver-side ratchets, SHA-256 verified");
});

await Run("Padding: chat of different lengths and pings share one wire size", async () =>
{
    Assert(Protocol.PaddedLength(PacketType.Text, 1) == Protocol.PaddedLength(PacketType.Text, 50), "short/long differ");
    Assert(Protocol.PaddedLength(PacketType.Ping, 8) == Protocol.PaddedLength(PacketType.Text, 40), "ping/text differ");
    Assert(Protocol.PaddedLength(PacketType.FileChunk, 1000) == 1001, "bulk must not be padded");
    var buf = new byte[64]; "hi"u8.CopyTo(buf); buf[2] = (byte)PacketType.Text;
    Assert(Protocol.ParseInner(buf, out var t) == 2 && t == PacketType.Text, "inner parse");
    await Task.CompletedTask;
});

await Run("TPM identity: created non-exportable, reloads with same fingerprint, deleted cleanly", async () =>
{
    if (!CryptoService.TpmAvailable) { Console.WriteLine("      no TPM — skipped"); return; }
    string dir = Path.Combine(root, "tpm");
    string fp;
    var sw = Stopwatch.StartNew();
    using (var c1 = new CryptoService(dir, preferHardware: true))
    {
        Assert(c1.Storage == KeyStorage.Tpm, "not stored in TPM");
        fp = c1.Fingerprint;
        byte[] data = "x"u8.ToArray();
        Assert(CryptoService.Verify(c1.PublicKey, data, c1.Sign(data)), "TPM signature invalid");
        try { c1.ExportPrivateForLab(); throw new Exception("private key exported from TPM!"); }
        catch (System.Security.Cryptography.CryptographicException) { }
    }
    using (var c2 = new CryptoService(dir, preferHardware: true))
        Assert(c2.Fingerprint == fp && c2.Storage == KeyStorage.Tpm, "reload changed identity");
    CryptoService.DeleteIdentity(dir);
    Console.WriteLine($"      {fp} · create+sign+reload+delete in {sw.ElapsedMilliseconds} ms · private export refused");
});

await Run("Hardening: bidi/format characters stripped from file and peer names; received files carry Mark-of-the-Web", async () =>
{
    string spoof = "invoice‮fdp.exe";                       // renders as "invoiceexe.pdf"
    Assert(FileTransferService.SanitizeFileName(spoof) == "invoicefdp.exe", "RLO survived: " + FileTransferService.SanitizeFileName(spoof));
    Assert(TextGuard.SafeLabel("Bob​‮-PC\u0007", 64) == "Bob-PC", "label not sanitized");
    Assert(TextGuard.SafeLabel("Nguyễn Văn An", 64) == "Nguyễn Văn An", "legit Unicode damaged");

    // Never create an RLO-named file on disk: antivirus flags it (Trojan:Win32/Artoelo = RTLO trick).
    using var a = MakeNode("MWa"); using var b = MakeNode("MWb");
    a.Know(b); b.AutoAccept = true;
    string src = MakeFile("report.bin", 1 << 20);
    Guid id = a.Files.StartSend(b.Fp, src);
    var r = await b.WaitFinal(id);
    Assert(r.State == TransferState.Completed, "state " + r.State);
    string zone = File.ReadAllText(r.LocalPath! + ":Zone.Identifier");
    Assert(zone.Contains("ZoneId=3"), "Mark-of-the-Web missing");
    Console.WriteLine($"      saved as {Path.GetFileName(r.LocalPath)} · Zone.Identifier ZoneId=3");
});

await Run("Hardening: oversized chat record closes the session; 8-byte-only ping echo", async () =>
{
    using var a = MakeNode("TXa"); using var b = MakeNode("TXb");
    a.Know(b);
    var lost = new TaskCompletionSource<CloseReason>();
    b.Msg.SessionLost += (_, r) => lost.TrySetResult(r);
    await a.Msg.SendTextAsync(b.Fp, "hello");
    await b.NextText();
    await a.Msg.SendAsync(b.Fp, PacketType.Text, new byte[200_000]); // bypasses the sender-side cap
    var reason = await lost.Task.WaitAsync(TimeSpan.FromSeconds(5));
    Assert(reason == CloseReason.ProtocolError, "reason " + reason);
    Assert(b.Texts.Count == 0, "oversized text delivered");
});

await Run("Hardening: per-IP handshake rate limit protects the identity key", async () =>
{
    using var a = MakeNode("RLa");
    int admitted = 0, refused = 0;
    for (int i = 0; i < 45; i++)
    {
        using var c = new TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.3"), 0));
        await c.ConnectAsync(IPAddress.Loopback, a.Port);
        var buf = new byte[5];
        try
        {
            int n = await c.GetStream().ReadAsync(buf).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            if (n > 0) admitted++; else refused++;   // admitted peers immediately receive our Hello
        }
        catch { refused++; }                          // RST at the door
    }
    Console.WriteLine($"      45 rapid connections from one IP → {admitted} admitted, {refused} refused");
    Assert(admitted <= 30 && refused >= 15, "rate limit not enforced");
});

await Run("Hardening: discovery Sybil cap (4 identities per address)", async () =>
{
    using var victimKey = new CryptoService(Path.Combine(root, "sybil"));
    using var victim = new DiscoveryService(Guid.NewGuid(), victimKey, "victim", 1111, new DiscoveryOptions(48000 + Random.Shared.Next(0, 900), LoopbackOnly: true));
    var from = new IPEndPoint(IPAddress.Parse("127.0.0.9"), 5353);
    long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    for (int i = 0; i < 20; i++)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        string fp = CryptoService.ComputeFingerprint(spki);
        var id = Guid.NewGuid();
        byte[] sig = key.SignData(DiscoveryService.SignedBytes(1, id, fp, "fake", 9100, now), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        byte[] json = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { I = id, F = fp, N = "fake", P = 9100, T = now, K = spki, S = sig });
        byte[] pkt = new byte[5 + json.Length]; "HLC3"u8.CopyTo(pkt); pkt[4] = 1; json.CopyTo(pkt, 5);
        victim.Handle(pkt, from);
    }
    Assert(victim.Peers.Count == 4, $"listed {victim.Peers.Count} identities from one address");
    await Task.CompletedTask;
});

Console.WriteLine(failures == 0 ? "\nALL TESTS PASSED" : $"\n{failures} TEST(S) FAILED");
try { Directory.Delete(root, true); } catch { }
return failures == 0 ? 0 : 1;

// ===========================================================================
static class SwExt { public static double ElapsedSeconds(this Stopwatch s) => s.Elapsed.TotalSeconds; }

sealed class Node : IDisposable
{
    public CryptoService Crypto { get; }
    public MessagingService Msg { get; }
    public FileTransferService Files { get; }
    public string Fp => Crypto.Fingerprint;
    public int Port => Msg.ListenPort;
    public BlockingCollection<(string From, string Text)> Texts { get; } = new();
    public Task<(string From, string Text)> NextText() => Task.Run(() => Texts.TryTake(out var v, 10000) ? v : throw new TimeoutException("no text"));
    public bool AutoAccept, AutoReject;
    private readonly ConcurrentDictionary<Guid, ConcurrentQueue<TransferSnapshot>> _snaps = new();
    private readonly ConcurrentDictionary<string, int> _rtt = new();
    private bool _disposed;

    public Node(string dir, string name, bool allowPq = true)
    {
        Crypto = new CryptoService(Path.Combine(dir, "data"));
        Msg = new MessagingService(Crypto, name, preferredPort: 0, bindAddress: IPAddress.Loopback) { AllowPostQuantum = allowPq };
        Files = new FileTransferService(Msg, Path.Combine(dir, "dl"));
        Msg.TextReceived += (f, t) => Texts.Add((f, t));
        Msg.RttUpdated += (f, ms) => _rtt[f] = ms;
        Files.Updated += s =>
        {
            _snaps.GetOrAdd(s.Id, _ => new()).Enqueue(s);
            if (s.State == TransferState.AwaitingDecision)
            {
                if (AutoAccept) _ = Files.AcceptAsync(s.Id);
                else if (AutoReject) _ = Files.RejectAsync(s.Id);
            }
        };
        Msg.Start();
    }

    public void Know(Node other) => Msg.AddEndpoint(other.Fp, new IPEndPoint(IPAddress.Loopback, other.Port));

    public IEnumerable<TransferSnapshot> Seen(Guid id) => _snaps.TryGetValue(id, out var q) ? q : Enumerable.Empty<TransferSnapshot>();

    public async Task<int> WaitRtt(string fp)
    {
        for (int i = 0; i < 100; i++) { if (_rtt.TryGetValue(fp, out int v)) return v; await Task.Delay(100); }
        throw new TimeoutException("no RTT");
    }

    public async Task<TransferSnapshot> WaitFinal(Guid id, int sec = 60)
    {
        var until = DateTime.UtcNow.AddSeconds(sec);
        while (DateTime.UtcNow < until)
        {
            var last = Seen(id).LastOrDefault();
            if (last is { State: TransferState.Completed or TransferState.Failed or TransferState.Rejected or TransferState.Canceled })
                return last;
            await Task.Delay(50);
        }
        throw new TimeoutException($"transfer {id} not final; last={Seen(id).LastOrDefault()?.State}");
    }

    public async Task WaitState(Guid id, TransferState st)
    {
        for (int i = 0; i < 600; i++) { if (Seen(id).Any(s => s.State == st)) return; await Task.Delay(50); }
        throw new TimeoutException("state " + st);
    }

    public async Task WaitProgress(Guid id, double fraction)
    {
        for (int i = 0; i < 1200; i++)
        {
            var l = Seen(id).LastOrDefault();
            if (l is not null && l.Size > 0 && l.Done >= l.Size * fraction && l.State == TransferState.Transferring) return;
            if (l is { State: TransferState.Completed or TransferState.Verifying }) return; // finished before the milestone was observed
            await Task.Delay(20);
        }
        throw new TimeoutException("progress; last=" + string.Join(" > ", Seen(id).TakeLast(6).Select(x => $"{x.State}@{x.Done * 100 / Math.Max(1, x.Size)}%")));
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Files.Dispose(); Msg.Dispose(); Crypto.Dispose();
    }
}

/// <summary>Active MITM: forwards TCP but flips one bit after N bytes client → server.</summary>
sealed class TamperProxy : IDisposable
{
    private readonly TcpListener _l = new(IPAddress.Loopback, 0);
    private readonly int _target;
    private readonly long _flipAfter;
    private readonly CancellationTokenSource _cts = new();
    private int _flipped;
    public int Port { get; }
    public long FlippedAt { get; private set; } = -1;

    public TamperProxy(int target, long flipAfterBytes)
    {
        _target = target; _flipAfter = flipAfterBytes;
        _l.Start(); Port = ((IPEndPoint)_l.LocalEndpoint).Port;
        _ = Task.Run(async () =>
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient c;
                try { c = await _l.AcceptTcpClientAsync(_cts.Token); } catch { return; }
                var s = new TcpClient();
                await s.ConnectAsync(IPAddress.Loopback, _target);
                _ = Pump(c.GetStream(), s.GetStream(), tamper: true);
                _ = Pump(s.GetStream(), c.GetStream(), tamper: false);
            }
        });
    }

    private async Task Pump(NetworkStream from, NetworkStream to, bool tamper)
    {
        var buf = new byte[65536]; long total = 0;
        try
        {
            int n;
            while ((n = await from.ReadAsync(buf)) > 0)
            {
                if (tamper && total + n > _flipAfter && Interlocked.Exchange(ref _flipped, 1) == 0)
                {
                    int i = (int)Math.Max(0, _flipAfter - total);
                    buf[i] ^= 0x01;
                    FlippedAt = total + i;
                }
                total += n;
                await to.WriteAsync(buf.AsMemory(0, n));
            }
        }
        catch { }
        finally { from.Close(); to.Close(); }
    }

    public void Dispose() { _cts.Cancel(); _l.Stop(); }
}
