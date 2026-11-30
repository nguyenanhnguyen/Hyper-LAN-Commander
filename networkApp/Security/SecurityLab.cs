using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp.Security
{
    public enum LabOutcome { Blocked, Vulnerable, Error }

    public sealed record LabResult(string Id, string Attack, string Technique, string Defense,
                                   LabOutcome Outcome, string Evidence, long ElapsedMs);

    /// <summary>
    /// Attack Lab: two real nodes (Alice → Bob) on 127.0.0.1 with throw-away identities, a record-aware MITM
    /// proxy in between, and one scenario per classic attack. Where meaningful, a control run shows
    /// the attack technique itself works (so "blocked" is not an artefact of a broken test).
    /// Runs isolated (loopback, temp dirs, private discovery port) and produces deterministic evidence.
    /// </summary>
    public sealed class SecurityLab
    {
        private static string P(string vi, string en) => Localization.Pick(vi, en);

        public static int ScenarioCount => 19;

        public async Task RunAllAsync(Action<LabResult> onResult, CancellationToken ct)
        {
            string root = Path.Combine(Path.GetTempPath(), "HyperLAN-lab-" + Guid.NewGuid().ToString("N")[..8]);
            try
            {
                var scenarios = new Func<string, CancellationToken, Task<LabResult>>[]
                {
                    Eavesdrop, TrafficAnalysis, BitFlip, Replay, Drop, Reorder, Inject,
                    KeySubstitution, Impersonation, Downgrade, PqDowngrade, HarvestNowDecryptLater,
                    ForwardSecrecy, DiscoverySpoofing, SybilFlood, ZeroTrust, OversizedFrame, FloodAndSlowloris, Fuzzing,
                };
                foreach (var s in scenarios)
                {
                    ct.ThrowIfCancellationRequested();
                    var sw = Stopwatch.StartNew();
                    LabResult r;
                    try { r = await s(Path.Combine(root, Guid.NewGuid().ToString("N")[..6]), ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { throw; }
                    catch (Exception ex) { r = new LabResult(s.Method.Name, s.Method.Name, "", "", LabOutcome.Error, ex.Message, 0); }
                    onResult(r with { ElapsedMs = sw.ElapsedMilliseconds });
                }
            }
            finally
            {
                await Task.Delay(300).ConfigureAwait(false);
                try { Directory.Delete(root, recursive: true); } catch { }
            }
        }

        // =====================================================================
        //  Confidentiality
        // =====================================================================

        private async Task<LabResult> Eavesdrop(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            using var proxy = new LabProxy(bob.Port, null);
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);

            for (int i = 0; i < 20; i++)
                await alice.Msg.SendTextAsync(bob.Fp, $"TOP-SECRET #{i} password=hunter2", ct).ConfigureAwait(false);
            await WaitFor(() => bob.Texts.Count >= 20, 3000).ConfigureAwait(false);

            byte[] wire = proxy.CapturedBytes();
            int hits = CountOccurrences(wire, "hunter2"u8.ToArray()) + CountOccurrences(wire, "TOP-SECRET"u8.ToArray());
            var sealedBodies = proxy.AllRecords().Where(r => r[0] == (byte)RecordType.Sealed).SelectMany(r => r.Skip(5)).ToArray();
            double entropy = ShannonEntropy(sealedBodies);
            var kinds = proxy.AllRecords().Select(r => (char)r[0]).Distinct();

            bool ok = hits == 0 && bob.Texts.Count >= 20;
            return new LabResult("eavesdrop",
                P("Nghe lén thụ động", "Passive eavesdropping"),
                P("Ghi toàn bộ byte trên dây khi Alice gửi 20 tin chứa \"password=hunter2\", rồi tìm chuỗi rõ.",
                  "Record every byte while Alice sends 20 messages containing \"password=hunter2\", then search for plaintext."),
                P("AES-256-GCM cho mọi record; loại gói nằm trong ciphertext.", "AES-256-GCM on every record; packet type inside the ciphertext."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"{wire.Length / 1024.0:0.0} KB bắt được · {hits} lần thấy bí mật · entropy {entropy:0.000} bit/byte · record thấy được: {string.Join(", ", kinds)} · Bob nhận {bob.Texts.Count}/20.",
                  $"{wire.Length / 1024.0:0.0} KB captured · {hits} secret hits · entropy {entropy:0.000} bits/byte · visible records: {string.Join(", ", kinds)} · Bob got {bob.Texts.Count}/20."), 0);
        }

        private async Task<LabResult> TrafficAnalysis(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            using var proxy = new LabProxy(bob.Port, null);
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);

            string[] messages = { "k", "yes", "see you at 9", "transfer 5,000 USD to account 1234-5678 now" };
            foreach (var m in messages)
            {
                await alice.Msg.SendTextAsync(bob.Fp, m, ct).ConfigureAwait(false);
                await Task.Delay(40, ct).ConfigureAwait(false);
            }
            await WaitFor(() => bob.Texts.Count >= messages.Length, 2000).ConfigureAwait(false);

            var sizes = proxy.ClientToServer.Skip(2).Where(r => r[0] == (byte)RecordType.Sealed).Select(r => r.Length).Distinct().ToList();
            bool ok = sizes.Count == 1;
            return new LabResult("traffic",
                P("Phân tích lưu lượng (độ dài tin nhắn)", "Traffic analysis (message length)"),
                P($"Đoán nội dung qua kích thước gói: gửi {messages.Length} tin dài 1–{messages.Max(m => m.Length)} ký tự xen giữa heartbeat.",
                  $"Infer content from packet size: send {messages.Length} messages of 1–{messages.Max(m => m.Length)} chars between heartbeats."),
                P("Padding kiểu TLS 1.3: gói điều khiển được làm tròn theo bucket (64 B, 128 B, …).", "TLS 1.3-style padding: control records rounded up to buckets (64 B, 128 B, …)."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Chat + ping → {sizes.Count} kích thước record duy nhất trên dây: {string.Join(", ", sizes)} B. Không phân biệt được tin ngắn/dài/heartbeat.",
                  $"Chat + pings → {sizes.Count} distinct wire size(s): {string.Join(", ", sizes)} B. Short, long and heartbeat records are indistinguishable."), 0);
        }

        // =====================================================================
        //  Integrity (active MITM on the record stream)
        // =====================================================================

        private Task<LabResult> BitFlip(string dir, CancellationToken ct) => IntegrityAttack(dir, ct, "bitflip",
            P("Sửa nội dung gói (lật 1 bit)", "Packet tampering (flip one bit)"),
            P("Proxy lật 1 bit giữa ciphertext của record #4.", "Proxy flips one bit in the ciphertext of record #4."),
            P("Tag GCM 128-bit — sai 1 bit là fail-closed.", "128-bit GCM tag — any change fails closed."),
            (i, rec, outp) => { if (i == 4) rec[5 + (rec.Length - 5) / 2] ^= 0x01; outp.Add(rec); });

        private Task<LabResult> Replay(string dir, CancellationToken ct) => IntegrityAttack(dir, ct, "replay",
            P("Phát lại gói", "Replay attack"),
            P("Proxy gửi record #4 hai lần (ciphertext hợp lệ đã bắt được).", "Proxy sends a valid captured record (#4) twice."),
            P("Nonce = bộ đếm ngầm định → bản sao giải mã sai nonce.", "Implicit counter nonce → the copy fails under the next nonce."),
            (i, rec, outp) => { outp.Add(rec); if (i == 4) outp.Add((byte[])rec.Clone()); });

        private Task<LabResult> Drop(string dir, CancellationToken ct) => IntegrityAttack(dir, ct, "drop",
            P("Xóa gói lặng lẽ", "Silent deletion"),
            P("Proxy nuốt record #4 (vd. xóa lệnh \"hủy\").", "Proxy swallows record #4 (e.g. suppress a \"cancel\")."),
            P("Bộ đếm lệch → record kế tiếp bị loại.", "Counter gap → next record rejected."),
            (i, rec, outp) => { if (i != 4) outp.Add(rec); });

        private Task<LabResult> Reorder(string dir, CancellationToken ct)
        {
            byte[]? held = null;
            return IntegrityAttack(dir, ct, "reorder",
                P("Đảo thứ tự gói", "Reordering"),
                P("Proxy giữ #4, gửi #5 trước.", "Proxy holds #4 and sends #5 first."),
                P("Nonce tuần tự buộc đúng thứ tự.", "Sequential nonces enforce order."),
                (i, rec, outp) =>
                {
                    if (i == 4) { held = rec; return; }
                    outp.Add(rec);
                    if (i == 5 && held is not null) outp.Add(held);
                });
        }

        private Task<LabResult> Inject(string dir, CancellationToken ct) => IntegrityAttack(dir, ct, "inject",
            P("Chèn gói giả", "Forged record injection"),
            P("Proxy chèn record Sealed tự chế trước #4.", "Proxy injects a home-made Sealed record before #4."),
            P("Không có khóa thì không tạo được tag hợp lệ (2⁻¹²⁸).", "No key, no valid tag (2⁻¹²⁸)."),
            (i, rec, outp) =>
            {
                if (i == 4)
                {
                    var forged = new byte[5 + 80];
                    RandomNumberGenerator.Fill(forged.AsSpan(5));
                    Protocol.WriteHeader(forged, RecordType.Sealed, 80);
                    outp.Add(forged);
                }
                outp.Add(rec);
            });

        private async Task<LabResult> IntegrityAttack(string dir, CancellationToken ct, string id, string attack,
                                                      string technique, string defense, LabProxy.Transform transform)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            using var proxy = new LabProxy(bob.Port, transform);
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);

            var sent = new HashSet<string>();
            for (int i = 0; i < 10; i++)
            {
                string m = $"transfer #{i}: 100 USD → account 12345";
                sent.Add(m);
                try { await alice.Msg.SendTextAsync(bob.Fp, m, ct).ConfigureAwait(false); } catch { }
                await Task.Delay(30, ct).ConfigureAwait(false);
            }
            bool detected = await WaitFor(() => bob.Lost.Contains(CloseReason.Tampered), 3000).ConfigureAwait(false);
            int corrupted = bob.Texts.Count(t => !sent.Contains(t));
            int dupes = bob.Texts.GroupBy(t => t).Count(g => g.Count() > 1);

            bool ok = detected && corrupted == 0 && dupes == 0;
            return new LabResult(id, attack, technique, defense, ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Bob cắt phiên: {string.Join(",", bob.Lost.Distinct())} · {bob.Texts.Count} tin nguyên vẹn · {corrupted} tin hỏng lọt qua · {dupes} tin trùng.",
                  $"Bob closed the session: {string.Join(",", bob.Lost.Distinct())} · {bob.Texts.Count} intact · {corrupted} corrupted accepted · {dupes} duplicates."), 0);
        }

        // =====================================================================
        //  Authentication & negotiation
        // =====================================================================

        private async Task<LabResult> KeySubstitution(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            using var mallory = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            string evilEph = Convert.ToBase64String(mallory.ExportSubjectPublicKeyInfo());
            using var proxy = new LabProxy(bob.Port, RewriteHello(json => json["Eph"] = evilEph));
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);

            Exception? err = null;
            try { await alice.Msg.SendTextAsync(bob.Fp, "hello bob", ct).ConfigureAwait(false); }
            catch (Exception ex) { err = ex; }
            await WaitFor(() => !bob.Rejected.IsEmpty, 3000).ConfigureAwait(false);

            bool ok = bob.Texts.IsEmpty && bob.Rejected.Contains(CloseReason.AuthFailed);
            return new LabResult("keysub",
                P("MITM chủ động: tráo khóa Diffie-Hellman", "Active MITM: Diffie-Hellman key substitution"),
                P("Mallory thay khóa ECDH tạm trong Hello của Alice bằng khóa của mình.", "Mallory swaps Alice's ephemeral ECDH key in her Hello for his own."),
                P("Cả hai Hello nằm trong transcript được ký, transcript này cũng là salt của KDF.", "Both Hellos are in the signed transcript, which also salts the KDF."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Bob từ chối: {string.Join(",", bob.Rejected.Distinct())} · Alice: {Short(err)} · 0 byte dữ liệu người dùng bị lộ.",
                  $"Bob refused: {string.Join(",", bob.Rejected.Distinct())} · Alice: {Short(err)} · 0 user bytes exposed."), 0);
        }

        private async Task<LabResult> Impersonation(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var mallory = new LabNode(dir, "mallory", displayName: "bob");
            using var alice = new LabNode(dir, "alice");
            alice.Msg.AddEndpoint(bob.Fp, new IPEndPoint(IPAddress.Loopback, mallory.Port)); // as after ARP/DNS spoofing

            Exception? err = null;
            try { await alice.Msg.SendTextAsync(bob.Fp, "my bank PIN is 4321", ct).ConfigureAwait(false); }
            catch (Exception ex) { err = ex; }
            await Task.Delay(300, ct).ConfigureAwait(false);

            bool ok = err is PeerUnavailableException { Reason: CloseReason.IdentityMismatch } && mallory.Texts.IsEmpty;
            return new LabResult("impersonation",
                P("Mạo danh (chiếm địa chỉ, trùng tên)", "Impersonation (hijacked address, same name)"),
                P("Địa chỉ của Bob trỏ sang máy Mallory; Mallory tự xưng \"bob\".", "Bob's address points to Mallory, who calls himself \"bob\"."),
                P("Định danh = fingerprint khóa, không phải IP hay tên.", "Identity = key fingerprint, never IP or name."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Mong đợi {bob.Fp}, gặp {mallory.Fp} → {Short(err)} · Mallory nhận {mallory.Texts.Count} tin.",
                  $"Expected {bob.Fp}, met {mallory.Fp} → {Short(err)} · Mallory got {mallory.Texts.Count} messages."), 0);
        }

        private async Task<LabResult> Downgrade(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            using var proxy = new LabProxy(bob.Port, RewriteHello(json => json["V"] = 2));
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);
            try { await alice.Msg.SendTextAsync(bob.Fp, "hi", ct).ConfigureAwait(false); } catch { }
            await WaitFor(() => !bob.Rejected.IsEmpty, 3000).ConfigureAwait(false);

            bool ok = bob.Rejected.Contains(CloseReason.ProtocolError) && bob.Texts.IsEmpty;
            return new LabResult("downgrade",
                P("Hạ cấp phiên bản giao thức", "Protocol version downgrade"),
                P("Proxy sửa version trong Hello về bản cũ (không có ML-KEM, không ratchet).", "Proxy rewrites the Hello version to the older protocol (no ML-KEM, no ratchet)."),
                P("Không có fallback; version nằm trong transcript đã ký.", "No fallback; the version is in the signed transcript."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Bob từ chối: {string.Join(",", bob.Rejected.Distinct())} · 0 tin trao đổi.", $"Bob refused: {string.Join(",", bob.Rejected.Distinct())} · no messages exchanged."), 0);
        }

        private async Task<LabResult> PqDowngrade(string dir, CancellationToken ct)
        {
            if (!MlKem768.IsSupported) return Skipped("pqdowngrade", P("Hạ cấp hậu lượng tử", "Post-quantum downgrade"));
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            // Strip ML-KEM in both directions so each side believes the other is classical-only.
            var strip = RewriteHello(json => { json.AsObject().Remove("Kem"); json["Kex"] = new JsonArray(Handshake.SuiteClassical); });
            using var proxy = new LabProxy(bob.Port, strip, strip);
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);
            try { await alice.Msg.SendTextAsync(bob.Fp, "hi", ct).ConfigureAwait(false); } catch { }
            await WaitFor(() => !bob.Rejected.IsEmpty, 3000).ConfigureAwait(false);

            bool ok = bob.Texts.IsEmpty && bob.Rejected.Contains(CloseReason.AuthFailed);
            return new LabResult("pqdowngrade",
                P("Hạ cấp hậu lượng tử (xóa ML-KEM)", "Post-quantum downgrade (strip ML-KEM)"),
                P("Proxy xóa khóa ML-KEM và danh sách suite ở cả hai chiều để ép về ECDH thuần (dễ bị máy tính lượng tử phá).",
                  "Proxy removes the ML-KEM key and suite list in both directions to force pure ECDH (quantum-breakable)."),
                P("Danh sách suite nằm trong transcript đã ký → mỗi bên thấy transcript khác nhau → chữ ký sai.",
                  "Suite lists are in the signed transcript → the sides see different transcripts → signatures fail."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Bob từ chối: {string.Join(",", bob.Rejected.Distinct())} · không có phiên classical nào được thiết lập.",
                  $"Bob refused: {string.Join(",", bob.Rejected.Distinct())} · no classical session was established."), 0);
        }

        /// <summary>
        /// A future quantum computer breaks ECDH. Simulated by handing the attacker the real ECDH secret.
        /// Control: classical session → decrypted. Hybrid session → still sealed (ML-KEM secret unknown).
        /// </summary>
        private async Task<LabResult> HarvestNowDecryptLater(string dir, CancellationToken ct)
        {
            if (!MlKem768.IsSupported) return Skipped("hndl", P("Thu trước – giải mã sau", "Harvest now, decrypt later"));
            bool classical = await QuantumAttackAsync(Path.Combine(dir, "c"), allowPq: false, ct).ConfigureAwait(false);
            bool hybrid = await QuantumAttackAsync(Path.Combine(dir, "h"), allowPq: true, ct).ConfigureAwait(false);

            bool ok = classical && !hybrid;
            return new LabResult("hndl",
                P("Thu trước – giải mã sau (đối thủ lượng tử)", "Harvest now, decrypt later (quantum adversary)"),
                P("Ghi lại phiên hôm nay; giả lập máy tính lượng tử tương lai bằng cách trao cho kẻ tấn công bí mật ECDH thật, rồi giải mã.",
                  "Record today's session; simulate a future quantum computer by handing the attacker the real ECDH secret, then decrypt."),
                P("Trao đổi khóa hybrid ECDHE-P256 + ML-KEM-768 (FIPS 203): an toàn nếu ít nhất một trong hai còn đứng vững.",
                  "Hybrid ECDHE-P256 + ML-KEM-768 (FIPS 203): secure as long as either primitive is unbroken."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Đối chứng — phiên chỉ ECDH: {(classical ? "bị giải mã" : "không giải mã được")} · phiên hybrid ML-KEM: {(hybrid ? "bị giải mã" : "0 byte khôi phục được")}.",
                  $"Control — ECDH-only session: {(classical ? "decrypted" : "not decrypted")} · hybrid ML-KEM session: {(hybrid ? "decrypted" : "0 bytes recovered")}."), 0);
        }

        private static async Task<bool> QuantumAttackAsync(string dir, bool allowPq, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob", allowPq: allowPq);
            using var alice = new LabNode(dir, "alice", allowPq: allowPq);
            byte[]? z = null;
            bob.Msg.LabEcdhTap = s => z ??= s;
            using var proxy = new LabProxy(bob.Port, null);
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);
            await alice.Msg.SendTextAsync(bob.Fp, "launch code 0000", ct).ConfigureAwait(false);
            await WaitFor(() => !bob.Texts.IsEmpty, 2000).ConfigureAwait(false);

            var (helloA, helloB, kemCt, firstSealed) = proxy.Handshake();
            if (z is null) return false;
            var keys = Handshake.FromSecret(z, helloA, helloB, kemCt, kemCt is null ? Handshake.SuiteClassical : Handshake.SuiteHybrid);
            return TryOpen(keys.InitiatorToResponder, firstSealed);
        }

        /// <summary>Record, then steal both long-term private keys; try every ECDH combination seen on the wire.</summary>
        private async Task<LabResult> ForwardSecrecy(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            using var proxy = new LabProxy(bob.Port, null);
            alice.Msg.AddEndpoint(bob.Fp, proxy.EndPoint);
            await alice.Msg.SendTextAsync(bob.Fp, "the launch code is 0000", ct).ConfigureAwait(false);
            await WaitFor(() => !bob.Texts.IsEmpty, 2000).ConfigureAwait(false);

            var (helloA, helloB, kemCt, firstSealed) = proxy.Handshake();
            var stolen = new[] { alice.Crypto.ExportPrivateForLab(), bob.Crypto.ExportPrivateForLab() };
            byte[] ephA = Convert.FromBase64String(JsonNode.Parse(helloA)!["Eph"]!.GetValue<string>());
            byte[] ephB = Convert.FromBase64String(JsonNode.Parse(helloB)!["Eph"]!.GetValue<string>());

            int attempts = 0, cracked = 0;
            foreach (var priv in stolen)
            foreach (var pub in new[] { ephA, ephB, alice.Crypto.PublicKey, bob.Crypto.PublicKey })
            foreach (var suite in new[] { Handshake.SuiteHybrid, Handshake.SuiteClassical })
            {
                attempts++;
                using var key = ECDiffieHellman.Create(priv);
                using var other = ECDiffieHellman.Create();
                other.ImportSubjectPublicKeyInfo(pub, out _);
                byte[] z = key.DeriveRawSecretAgreement(other.PublicKey);
                var keys = Handshake.FromSecret(z, helloA, helloB, kemCt, suite);
                if (TryOpen(keys.InitiatorToResponder, firstSealed)) cracked++;
            }

            bool ok = cracked == 0;
            return new LabResult("pfs",
                P("Forward secrecy: lộ khóa dài hạn của cả hai máy", "Forward secrecy: both long-term keys stolen"),
                P("Ghi phiên, sau đó lấy cắp khóa danh tính của Alice và Bob, thử mọi tổ hợp ECDH với các public key trên dây.",
                  "Record a session, later steal both identity keys and try every ECDH combination with public keys seen on the wire."),
                P("Khóa phiên chỉ đến từ bí mật tạm thời (ECDHE + ML-KEM), bị hủy ngay sau bắt tay; danh tính chỉ dùng để ký.",
                  "Session keys come only from ephemeral secrets (ECDHE + ML-KEM), destroyed after the handshake; identities only sign."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"{attempts} cách khôi phục khóa → {cracked} thành công.", $"{attempts} key-recovery attempts → {cracked} succeeded."), 0);
        }

        private async Task<LabResult> DiscoverySpoofing(string dir, CancellationToken ct)
        {
            using var victimKey = new CryptoService(Path.Combine(dir, "victim"));
            using var bobKey = new CryptoService(Path.Combine(dir, "bob"));
            using var malloryKey = new CryptoService(Path.Combine(dir, "mallory"));
            int port = FreeUdpPort();
            var opts = new DiscoveryOptions(port, LoopbackOnly: true);
            using var victim = new DiscoveryService(Guid.NewGuid(), victimKey, "victim", 1111, opts);
            using var bob = new DiscoveryService(Guid.NewGuid(), bobKey, "bob", 2222, opts);  // packet factory only
            var bobId = Guid.NewGuid();
            var attacker = new IPEndPoint(IPAddress.Parse("127.0.0.66"), 5353);

            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var bobLan = new IPEndPoint(IPAddress.Loopback, 40000);
            byte[] genuine1 = bob.BuildPacket(1);
            victim.Handle(genuine1, bobLan);
            // A genuine packet captured earlier (signed 3 s ago), then Bob's current announcement.
            byte[] captured = SignedWith(bobKey, new DiscoveryService.Msg(bobId, bobKey.Fingerprint, "bob", 2222, now - 3000, bobKey.PublicKey, null));
            victim.Handle(SignedWith(bobKey, new DiscoveryService.Msg(bobId, bobKey.Fingerprint, "bob", 2222, now, bobKey.PublicKey, null)), bobLan);
            await Task.Delay(5, ct).ConfigureAwait(false);
            var forged = new List<(string What, byte[] Packet)>
            {
                ("unsigned", Packet(1, new DiscoveryService.Msg(bobId, bobKey.Fingerprint, "bob", 6666, now, null, null))),
                ("key ≠ fingerprint", SignedWith(malloryKey, new DiscoveryService.Msg(bobId, bobKey.Fingerprint, "bob", 6666, now, malloryKey.PublicKey, null))),
                ("forged signature", SignedWith(malloryKey, new DiscoveryService.Msg(bobId, bobKey.Fingerprint, "bob", 6666, now, bobKey.PublicKey, null))),
                ("tampered port", Tamper(genuine1)),
                ("replay", captured),
                ("stale timestamp", SignedWith(bobKey, new DiscoveryService.Msg(bobId, bobKey.Fingerprint, "bob", 6666, now - 600_000, bobKey.PublicKey, null))),
            };
            long before = victim.RejectedPackets;
            foreach (var (_, pkt) in forged) victim.Handle(pkt, attacker);
            long rejected = victim.RejectedPackets - before;

            var listed = victim.Peers.FirstOrDefault(p => p.Fingerprint == bobKey.Fingerprint);
            bool ok = rejected == forged.Count && listed?.TcpEndPoint.Port == 2222;
            return new LabResult("discovery",
                P("Giả mạo & phát lại gói discovery", "Discovery spoofing & replay"),
                P("Kẻ tấn công phát gói UDP tự xưng là Bob để hút kết nối về máy mình: gói không ký, ký bằng khóa khác, sửa cổng, phát lại, timestamp cũ.",
                  "Attacker broadcasts UDP packets claiming to be Bob to attract connections: unsigned, wrong key, tampered port, replayed, stale."),
                P("Mọi gói discovery được ký ECDSA bằng khóa danh tính; khóa phải băm ra đúng fingerprint; timestamp đơn điệu ±5 phút.",
                  "Every discovery packet is ECDSA-signed by the identity key, which must hash to the fingerprint; monotonic timestamp ±5 min."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"{rejected}/{forged.Count} gói giả bị loại ({string.Join(", ", forged.Select(f => f.What))}) · danh sách chỉ có Bob thật ở cổng {listed?.TcpEndPoint.Port}.",
                  $"{rejected}/{forged.Count} forged packets dropped ({string.Join(", ", forged.Select(f => f.What))}) · only the genuine Bob is listed (port {listed?.TcpEndPoint.Port})."), 0);
        }

        /// <summary>Identities cost nothing to mint: one host floods discovery with 200 validly signed fake peers.</summary>
        private async Task<LabResult> SybilFlood(string dir, CancellationToken ct)
        {
            using var victimKey = new CryptoService(Path.Combine(dir, "victim"));
            using var victim = new DiscoveryService(Guid.NewGuid(), victimKey, "victim", 1111, new DiscoveryOptions(FreeUdpPort(), LoopbackOnly: true));
            var attacker = new IPEndPoint(IPAddress.Parse("127.0.0.77"), 5353);
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            const int fakes = 200;
            for (int i = 0; i < fakes; i++)
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                byte[] spki = key.ExportSubjectPublicKeyInfo();
                var m = new DiscoveryService.Msg(Guid.NewGuid(), CryptoService.ComputeFingerprint(spki), $"printer-{i}", 9100, now, spki, null);
                byte[] sig = key.SignData(DiscoveryService.SignedBytes(1, m.I, m.F, m.N, m.P, m.T), HashAlgorithmName.SHA256,
                                          DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                victim.Handle(Packet(1, m with { S = sig }), attacker);
                if (i % 40 == 39) await Task.Delay(1050, ct).ConfigureAwait(false); // stay under the per-IP packet rate
            }
            int listed = victim.Peers.Count;
            bool ok = listed <= 4;
            return new LabResult("sybil",
                P("Lũ danh tính giả (Sybil) qua discovery", "Sybil flood via discovery"),
                P($"Một máy tự sinh {fakes} cặp khóa và phát {fakes} gói discovery có chữ ký hợp lệ để làm ngập danh sách thiết bị.",
                  $"One host mints {fakes} key pairs and sends {fakes} validly signed discovery packets to flood the device list."),
                P("Chữ ký chỉ chứng minh sở hữu khóa, không chứng minh là máy thật: giới hạn 4 danh tính/IP, 256 tổng, 40 gói/giây/IP trước khi kiểm chữ ký.",
                  "A signature proves key possession, not a real host: cap 4 identities per IP, 256 total, 40 packets/s per IP before verification."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"{fakes} danh tính giả → {listed} được liệt kê · {victim.RejectedPackets} bị loại.",
                  $"{fakes} fake identities → {listed} listed · {victim.RejectedPackets} rejected."), 0);
        }

        private async Task<LabResult> ZeroTrust(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            bob.Msg.IdentityFilter = _ => false; // lockdown with an empty allowlist
            alice.Msg.AddEndpoint(bob.Fp, new IPEndPoint(IPAddress.Loopback, bob.Port));
            try { await alice.Msg.SendTextAsync(bob.Fp, "let me in", ct).ConfigureAwait(false); } catch { }
            await WaitFor(() => !bob.Rejected.IsEmpty, 3000).ConfigureAwait(false);
            bool refused = bob.Texts.IsEmpty && bob.Rejected.Contains(CloseReason.Policy);

            bob.Msg.IdentityFilter = fp => fp == alice.Fp; // user verified Alice's safety number
            bool admitted = false;
            for (int i = 0; i < 3 && !admitted; i++)
            {
                try { await alice.Msg.SendTextAsync(bob.Fp, "verified now", ct).ConfigureAwait(false); } catch { }
                admitted = await WaitFor(() => bob.Texts.Contains("verified now"), 1500).ConfigureAwait(false);
            }

            bool ok = refused && admitted;
            return new LabResult("zerotrust",
                P("Zero-trust: danh tính lạ (Lockdown)", "Zero trust: unknown identity (Lockdown)"),
                P("Một máy có khóa hợp lệ nhưng chưa được xác minh cố kết nối khi Bob bật Lockdown.",
                  "A host with a valid key that has not been verified tries to connect while Bob is in Lockdown."),
                P("Chỉ danh tính đã đối chiếu safety number mới được nhận (kiểm sau khi xác thực mật mã).",
                  "Only safety-number-verified identities are admitted (checked after cryptographic authentication)."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"Chưa xác minh → {(refused ? "bị từ chối (Policy), 0 tin" : "lọt qua")} · sau khi xác minh → {(admitted ? "được nhận" : "vẫn bị chặn")}.",
                  $"Unverified → {(refused ? "refused (Policy), 0 messages" : "ADMITTED")} · after verification → {(admitted ? "admitted" : "still blocked")}."), 0);
        }

        // =====================================================================
        //  Availability
        // =====================================================================

        private async Task<LabResult> OversizedFrame(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            var results = new List<string>();
            long before = GC.GetTotalAllocatedBytes(precise: false);
            foreach (var (type, len) in new[] { ((byte)'H', int.MaxValue), ((byte)'H', 100_000), ((byte)'S', 50_000_000), ((byte)'K', 1088) })
            {
                using var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, bob.Port, ct).ConfigureAwait(false);
                var hdr = new byte[5];
                hdr[0] = type;
                BinaryPrimitives.WriteInt32LittleEndian(hdr.AsSpan(1), len);
                var sw = Stopwatch.StartNew();
                await c.GetStream().WriteAsync(hdr, ct).ConfigureAwait(false);
                bool closed = await WaitClosedAsync(c, 3000).ConfigureAwait(false);
                results.Add($"{(char)type} {len:N0} → {(closed ? $"closed {sw.ElapsedMilliseconds} ms" : "OPEN")}");
            }
            long allocatedKb = (GC.GetTotalAllocatedBytes(false) - before) / 1024;
            bool ok = results.All(r => r.Contains("closed")) && allocatedKb < 20_000;
            return new LabResult("oversize",
                P("DoS cạn RAM bằng khung khổng lồ", "Memory exhaustion via oversized frames"),
                P("Header tuyên bố thân 2 GB / Hello 100 KB / record 50 MB / KEM trước Hello.", "Headers declaring a 2 GB body / 100 KB Hello / 50 MB record / KEM before Hello."),
                P("Kiểm tra độ dài và thứ tự trước khi cấp phát.", "Length and ordering are validated before allocation."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable, $"{string.Join(" · ", results)} · Δalloc ≈ {allocatedKb:N0} KB", 0);
        }

        private async Task<LabResult> FloodAndSlowloris(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            alice.Msg.AddEndpoint(bob.Fp, new IPEndPoint(IPAddress.Loopback, bob.Port));

            var attackers = new List<TcpClient>();
            for (int i = 0; i < 40; i++)
            {
                var c = new TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
                try { await c.ConnectAsync(IPAddress.Loopback, bob.Port, ct).ConfigureAwait(false); attackers.Add(c); }
                catch { c.Dispose(); }
            }
            await Task.Delay(400, ct).ConfigureAwait(false);
            int refusedNow = (await Task.WhenAll(attackers.Select(c => WaitClosedAsync(c, 50))).ConfigureAwait(false)).Count(x => x);

            var sw = Stopwatch.StartNew();
            bool legitOk;
            try { await alice.Msg.SendTextAsync(bob.Fp, "still there?", ct).ConfigureAwait(false); legitOk = true; }
            catch { legitOk = false; }
            long legitMs = sw.ElapsedMilliseconds;

            sw.Restart();
            var dropped = await Task.WhenAll(attackers.Select(c => WaitClosedAsync(c, 9000))).ConfigureAwait(false);
            long dropMs = sw.ElapsedMilliseconds;
            foreach (var c in attackers) c.Dispose();

            bool ok = legitOk && refusedNow >= 40 - 16 && dropped.All(x => x);
            return new LabResult("flood",
                P("Connection flood + Slowloris", "Connection flood + Slowloris"),
                P("Một máy mở 40 kết nối TCP rồi im lặng để khóa người dùng thật.", "One host opens 40 TCP connections and stays silent to lock out real users."),
                P("≤ 16 kết nối chưa xác thực mỗi IP, 32 tổng, hạn chót bắt tay 6 s.", "≤ 16 unauthenticated connections per IP, 32 in total, 6 s handshake deadline."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"{refusedNow}/40 bị từ chối ngay · Alice vẫn vào được sau {legitMs} ms · {dropped.Count(x => x)}/40 socket im lặng bị đá sau {dropMs / 1000.0:0.0} s.",
                  $"{refusedNow}/40 refused immediately · Alice connected in {legitMs} ms · {dropped.Count(x => x)}/40 idle sockets dropped after {dropMs / 1000.0:0.0} s."), 0);
        }

        private async Task<LabResult> Fuzzing(string dir, CancellationToken ct)
        {
            using var bob = new LabNode(dir, "bob");
            using var alice = new LabNode(dir, "alice");
            alice.Msg.AddEndpoint(bob.Fp, new IPEndPoint(IPAddress.Loopback, bob.Port));

            const int cases = 48;
            var rng = new Random(1337);
            var payloads = Enumerable.Range(0, cases).Select(i =>
            {
                byte[] junk = new byte[rng.Next(12, 3000)];
                rng.NextBytes(junk);
                switch (i % 4)
                {
                    case 0: junk[0] = (byte)'H'; BinaryPrimitives.WriteInt32LittleEndian(junk.AsSpan(1, 4), rng.Next(0, 4000)); break;
                    case 1: junk[0] = (byte)'H'; BinaryPrimitives.WriteInt32LittleEndian(junk.AsSpan(1, 4), junk.Length - 5); junk[5] = (byte)'{'; break;
                    case 2: junk[0] = (byte)'S'; BinaryPrimitives.WriteInt32LittleEndian(junk.AsSpan(1, 4), junk.Length - 5); break;
                }
                return junk;
            }).ToList();

            var outcomes = await Task.WhenAll(payloads.Select(async (junk, i) =>
            {
                using var c = new TcpClient(new IPEndPoint(IPAddress.Parse($"127.0.0.{10 + i}"), 0)); // many sources
                await c.ConnectAsync(IPAddress.Loopback, bob.Port, ct).ConfigureAwait(false);
                try { await c.GetStream().WriteAsync(junk, ct).ConfigureAwait(false); } catch { }
                return await WaitClosedAsync(c, 8000).ConfigureAwait(false);
            })).ConfigureAwait(false);
            int closed = outcomes.Count(x => x);

            bool healthy;
            try { await alice.Msg.SendTextAsync(bob.Fp, "after fuzz", ct).ConfigureAwait(false); healthy = true; }
            catch { healthy = false; }

            bool ok = closed == cases && healthy;
            return new LabResult("fuzz",
                P("Fuzzing — dữ liệu rác / khung dị dạng", "Fuzzing — garbage & malformed frames"),
                P($"{cases} kết nối gửi byte ngẫu nhiên, Hello JSON hỏng, độ dài sai.", $"{cases} connections sending random bytes, broken Hello JSON, inconsistent lengths."),
                P("Parser phòng thủ: lỗi nào cũng chỉ đóng đúng kết nối đó.", "Defensive parser: any error closes only that connection."),
                ok ? LabOutcome.Blocked : LabOutcome.Vulnerable,
                P($"{closed}/{cases} bị đóng an toàn · dịch vụ {(healthy ? "vẫn hoạt động" : "đã ngừng")}.", $"{closed}/{cases} closed safely · service {(healthy ? "still running" : "stopped")}."), 0);
        }

        // =====================================================================
        //  Helpers
        // =====================================================================

        private static LabResult Skipped(string id, string name) => new(id, name, "", "", LabOutcome.Error,
            P("Hệ điều hành chưa hỗ trợ ML-KEM (cần Windows 11 24H2+)", "ML-KEM not available on this OS (needs Windows 11 24H2+)"), 0);

        private static string Short(Exception? ex) => ex is null ? "OK" : ex is PeerUnavailableException p ? $"{p.Reason}" : ex.GetType().Name;

        private static LabProxy.Transform RewriteHello(Action<JsonNode> edit) => (i, rec, outp) =>
        {
            if (i == 0 && rec[0] == (byte)RecordType.Hello)
            {
                var json = JsonNode.Parse(rec.AsSpan(5).ToArray())!;
                edit(json);
                byte[] body = Encoding.UTF8.GetBytes(json.ToJsonString());
                var forged = new byte[5 + body.Length];
                Protocol.WriteHeader(forged, RecordType.Hello, body.Length);
                body.CopyTo(forged, 5);
                outp.Add(forged);
                return;
            }
            outp.Add(rec);
        };

        /// <summary>Attempts to open the first sealed record (Alice's Auth, nonce 0) with a candidate key.</summary>
        private static bool TryOpen(byte[] trafficSecret, byte[] record)
        {
            try
            {
                using var cs = new CipherState((byte[])trafficSecret.Clone());
                byte[] body = record[5..];
                int plain = body.Length - Protocol.TagSize;
                cs.OpenInPlace(body.AsSpan(0, plain), body.AsSpan(plain), record.AsSpan(0, 5));
                return true;
            }
            catch (CryptographicException) { return false; }
        }

        private static byte[] Packet(byte type, DiscoveryService.Msg m)
        {
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(m);
            var pkt = new byte[5 + json.Length];
            "HLC3"u8.CopyTo(pkt);
            pkt[4] = type;
            json.CopyTo(pkt, 5);
            return pkt;
        }

        private static byte[] SignedWith(CryptoService signer, DiscoveryService.Msg m)
            => Packet(1, m with { S = signer.Sign(DiscoveryService.SignedBytes(1, m.I, m.F, m.N, m.P, m.T)) });

        private static byte[] Tamper(byte[] genuine)
        {
            var json = JsonNode.Parse(genuine.AsSpan(5).ToArray())!;
            json["P"] = 6666;
            json["T"] = json["T"]!.GetValue<long>() + 10_000; // also look "fresher"
            byte[] body = Encoding.UTF8.GetBytes(json.ToJsonString());
            var pkt = new byte[5 + body.Length];
            genuine.AsSpan(0, 5).CopyTo(pkt);
            body.CopyTo(pkt, 5);
            return pkt;
        }

        private static int FreeUdpPort()
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return ((IPEndPoint)s.LocalEndPoint!).Port;
        }

        private static async Task<bool> WaitFor(Func<bool> cond, int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (cond()) return true;
                await Task.Delay(25).ConfigureAwait(false);
            }
            return cond();
        }

        /// <summary>true once the server closed the socket (EOF or RST).</summary>
        private static async Task<bool> WaitClosedAsync(TcpClient c, int timeoutMs)
        {
            var buf = new byte[4096];
            using var cts = new CancellationTokenSource(timeoutMs);
            try
            {
                var s = c.GetStream();
                while (await s.ReadAsync(buf, cts.Token).ConfigureAwait(false) > 0) { }
                return true;
            }
            catch (OperationCanceledException) { return false; }
            catch { return true; }
        }

        private static int CountOccurrences(byte[] hay, byte[] needle)
        {
            int count = 0;
            for (int i = hay.AsSpan().IndexOf(needle); i >= 0;)
            {
                count++;
                int next = hay.AsSpan(i + 1).IndexOf(needle);
                i = next < 0 ? -1 : i + 1 + next;
            }
            return count;
        }

        internal static double ShannonEntropy(byte[] data)
        {
            if (data.Length == 0) return 0;
            var freq = new int[256];
            foreach (byte b in data) freq[b]++;
            double h = 0;
            foreach (int f in freq)
            {
                if (f == 0) continue;
                double p = (double)f / data.Length;
                h -= p * Math.Log2(p);
            }
            return h;
        }

        // ---------------------------------------------------------------------
        private sealed class LabNode : IDisposable
        {
            public CryptoService Crypto { get; }
            public MessagingService Msg { get; }
            public ConcurrentQueue<string> Texts { get; } = new();
            public ConcurrentQueue<CloseReason> Lost { get; } = new();
            public ConcurrentQueue<CloseReason> Rejected { get; } = new();
            public string Fp => Crypto.Fingerprint;
            public int Port => Msg.ListenPort;

            public LabNode(string dir, string name, string? displayName = null, bool allowPq = true)
            {
                Crypto = new CryptoService(Path.Combine(dir, name)); // software key: the lab must be able to "steal" it
                Msg = new MessagingService(Crypto, displayName ?? name, preferredPort: 0, bindAddress: IPAddress.Loopback)
                {
                    AllowPostQuantum = allowPq,
                };
                Msg.TextReceived += (_, t) => Texts.Enqueue(t);
                Msg.SessionLost += (_, r) => Lost.Enqueue(r);
                Msg.ConnectionRejected += (_, r, _) => Rejected.Enqueue(r);
                Msg.Start();
            }

            public void Dispose()
            {
                Msg.Dispose();
                Crypto.Dispose();
            }
        }
    }

    /// <summary>
    /// Record-aware MITM proxy: splits each TCP direction into [header][body] records, lets a transform
    /// modify, drop, inject or reorder them, and captures everything. Only the first connection is attacked.
    /// </summary>
    internal sealed class LabProxy : IDisposable
    {
        public delegate void Transform(int index, byte[] record, List<byte[]> output);

        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly int _target;
        private readonly Transform? _c2s, _s2c;
        private readonly CancellationTokenSource _cts = new();
        private int _connections;

        public List<byte[]> ClientToServer { get; } = new();
        public List<byte[]> ServerToClient { get; } = new();
        public IPEndPoint EndPoint { get; }

        public LabProxy(int targetPort, Transform? clientToServer, Transform? serverToClient = null)
        {
            _target = targetPort;
            _c2s = clientToServer;
            _s2c = serverToClient;
            _listener.Start();
            EndPoint = (IPEndPoint)_listener.LocalEndpoint;
            _ = Task.Run(AcceptLoop);
        }

        public IEnumerable<byte[]> AllRecords()
        {
            lock (ClientToServer) lock (ServerToClient) return ClientToServer.Concat(ServerToClient).ToList();
        }

        public byte[] CapturedBytes() => AllRecords().SelectMany(r => r).ToArray();

        /// <summary>(initiator Hello body, responder Hello body, KEM ciphertext or null, first initiator Sealed record).</summary>
        public (byte[] HelloI, byte[] HelloR, byte[]? KemCt, byte[] FirstSealed) Handshake()
        {
            lock (ClientToServer) lock (ServerToClient)
            {
                byte[] helloI = ClientToServer.First(r => r[0] == (byte)RecordType.Hello)[5..];
                byte[] helloR = ServerToClient.First(r => r[0] == (byte)RecordType.Hello)[5..];
                byte[]? kem = ServerToClient.FirstOrDefault(r => r[0] == (byte)RecordType.Kem)?[5..];
                byte[] sealedRec = ClientToServer.First(r => r[0] == (byte)RecordType.Sealed);
                return (helloI, helloR, kem, sealedRec);
            }
        }

        private async Task AcceptLoop()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
                catch { return; }
                bool first = Interlocked.Increment(ref _connections) == 1;
                var server = new TcpClient();
                try { await server.ConnectAsync(IPAddress.Loopback, _target).ConfigureAwait(false); }
                catch { client.Dispose(); server.Dispose(); continue; }
                _ = Pump(client, server, first ? _c2s : null, first ? ClientToServer : null);
                _ = Pump(server, client, first ? _s2c : null, first ? ServerToClient : null);
            }
        }

        private static async Task Pump(TcpClient from, TcpClient to, Transform? transform, List<byte[]>? capture)
        {
            var src = from.GetStream();
            var dst = to.GetStream();
            var header = new byte[Protocol.HeaderSize];
            var output = new List<byte[]>();
            try
            {
                for (int index = 0; ; index++)
                {
                    await src.ReadExactlyAsync(header).ConfigureAwait(false);
                    int len = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(1));
                    if (len < 0 || len > 16 << 20) throw new IOException("bad length");
                    var rec = new byte[Protocol.HeaderSize + len];
                    header.CopyTo(rec, 0);
                    await src.ReadExactlyAsync(rec.AsMemory(Protocol.HeaderSize)).ConfigureAwait(false);
                    if (capture is not null) lock (capture) capture.Add((byte[])rec.Clone());

                    output.Clear();
                    if (transform is null) output.Add(rec);
                    else transform(index, rec, output);
                    foreach (var o in output) await dst.WriteAsync(o).ConfigureAwait(false);
                }
            }
            catch { }
            finally
            {
                from.Close();
                to.Close();
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
        }
    }
}
