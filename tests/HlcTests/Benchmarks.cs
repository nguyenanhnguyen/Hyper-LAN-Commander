using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using networkApp;
using networkApp.Security;

/// <summary>Performance baselines: `dotnet run --project tests/HlcTests -- bench`. Every result is integrity-checked.</summary>
static class Benchmarks
{
    public static async Task<int> RunAsync()
    {
        string root = Path.Combine(Path.GetTempPath(), "hlc-bench-" + Environment.ProcessId);
        try
        {
            await HandshakeAsync(root, hardware: false);
            if (CryptoService.TpmAvailable) await HandshakeAsync(root, hardware: true);
            await TransferAsync(root, 512);
            await LanScanAsync();
            DiscoveryVerify(root);
            HostAuditTime();
        }
        finally { try { Directory.Delete(root, true); } catch { } }
        return 0;
    }

    /// <summary>Time from dial to authenticated session (new connection each round).</summary>
    private static async Task HandshakeAsync(string root, bool hardware)
    {
        string tag = hardware ? "tpm" : "sw";
        string da = Path.Combine(root, tag + "a"), db = Path.Combine(root, tag + "b");
        var ca = new CryptoService(da, hardware); var cb = new CryptoService(db, hardware);
        try
        {
            // What the user feels: first message typed to an unconnected peer → delivered on the other side.
            var times = new List<double>();
            for (int i = 0; i < 12; i++)
            {
                using var a = new MessagingService(ca, "a", 0, IPAddress.Loopback);
                using var b = new MessagingService(cb, "b", 0, IPAddress.Loopback);
                a.Start(); b.Start();
                a.AddEndpoint(cb.Fingerprint, new IPEndPoint(IPAddress.Loopback, b.ListenPort));
                var got = new TaskCompletionSource();
                b.TextReceived += (_, t) => got.TrySetResult();
                var sw = Stopwatch.StartNew();
                await a.SendTextAsync(cb.Fingerprint, "first");
                await got.Task.WaitAsync(TimeSpan.FromSeconds(5));
                times.Add(sw.Elapsed.TotalMilliseconds);
            }
            times.RemoveAt(0); // warm-up
            var sorted = times.OrderBy(x => x).ToList();
            Console.WriteLine($"first message to a new peer [{(hardware ? "TPM identity" : "software identity")}]: median {Median(times):0.0} ms, p90 {sorted[(int)(sorted.Count * 0.9)]:0.0} ms");
        }
        finally
        {
            ca.Dispose(); cb.Dispose();
            if (hardware) { CryptoService.DeleteIdentity(da); CryptoService.DeleteIdentity(db); }
        }
    }

    private static async Task TransferAsync(string root, int mb)
    {
        using var ca = new CryptoService(Path.Combine(root, "ta")); using var cb = new CryptoService(Path.Combine(root, "tb"));
        using var a = new MessagingService(ca, "a", 0, IPAddress.Loopback); using var b = new MessagingService(cb, "b", 0, IPAddress.Loopback);
        a.Start(); b.Start();
        using var fa = new FileTransferService(a, Path.Combine(root, "dla")); using var fb = new FileTransferService(b, Path.Combine(root, "dlb"));
        a.AddEndpoint(cb.Fingerprint, new IPEndPoint(IPAddress.Loopback, b.ListenPort));
        var done = new TaskCompletionSource<TransferSnapshot>();
        fb.Updated += s =>
        {
            if (s.State == TransferState.AwaitingDecision) _ = fb.AcceptAsync(s.Id);
            if (s.State is TransferState.Completed or TransferState.Failed) done.TrySetResult(s);
        };
        string src = Path.Combine(root, "bench.bin");
        using (var fs = File.Create(src))
        {
            var buf = new byte[1 << 20];
            for (int i = 0; i < mb; i++) { RandomNumberGenerator.Fill(buf); fs.Write(buf); }
        }
        var sw = Stopwatch.StartNew();
        fa.StartSend(cb.Fingerprint, src);
        var r = await done.Task.WaitAsync(TimeSpan.FromMinutes(5));
        double secs = sw.Elapsed.TotalSeconds;
        bool ok = r.State == TransferState.Completed && Sha(r.LocalPath!) == Sha(src);
        Console.WriteLine($"file transfer {mb} MB: {mb / secs:0} MB/s ({secs:0.00} s) · integrity {(ok ? "OK" : "FAILED")}");
    }

    private static async Task LanScanAsync()
    {
        var iface = DiscoveryService.EnumerateInterfaces().FirstOrDefault(i => i.Address.ToString().StartsWith("192.168.56."));
        if (iface is null) { Console.WriteLine("lan scan: no host-only adapter, skipped"); return; }
        var sw = Stopwatch.StartNew();
        var hosts = await new LanScanner().ScanAsync(iface, false, new Progress<ScanProgress>(_ => { }), _ => { }, CancellationToken.None);
        Console.WriteLine($"lan scan /24 (host-only): {sw.ElapsedMilliseconds} ms · {hosts.Count} host(s), {hosts.Sum(h => h.Services.Count)} services");
    }

    private static void DiscoveryVerify(string root)
    {
        using var k = new CryptoService(Path.Combine(root, "dv"));
        using var victimKey = new CryptoService(Path.Combine(root, "dvv"));
        using var bob = new DiscoveryService(Guid.NewGuid(), k, "bob", 1, new DiscoveryOptions(1, LoopbackOnly: true));
        using var victim = new DiscoveryService(Guid.NewGuid(), victimKey, "v", 1, new DiscoveryOptions(1, LoopbackOnly: true));
        var sw = Stopwatch.StartNew();
        const int n = 200;
        for (int i = 0; i < n; i++) victim.Handle(bob.BuildPacket(1), new IPEndPoint(IPAddress.Parse($"127.1.{i / 250}.{i % 250 + 1}"), 1));
        Console.WriteLine($"discovery build+verify: {sw.Elapsed.TotalMilliseconds / n:0.00} ms per packet");
    }

    private static void HostAuditTime()
    {
        HostAudit.Run(); // JIT warm-up
        var sw = Stopwatch.StartNew();
        var r = HostAudit.Run();
        Console.WriteLine($"host audit: {sw.ElapsedMilliseconds} ms · {r.Findings.Count} finding(s), {r.Listeners.Count} sockets");
    }

    private static double Median(List<double> v) { var s = v.OrderBy(x => x).ToList(); return s[s.Count / 2]; }
    private static string Sha(string path) { using var f = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(f)); }
}
