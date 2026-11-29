using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp
{
    public enum TransferDirection { Send, Receive }

    public enum TransferState
    {
        Offering,          // sender: waiting for consent
        AwaitingDecision,  // receiver: waiting for Accept / Decline
        Preparing,         // receiver: re-hashing the existing .part before resuming
        Transferring,
        Reconnecting,      // sender: link lost, reconnecting to resume
        Paused,            // receiver: link lost, .part kept, waiting for the sender
        Verifying,         // SHA-256 comparison
        Completed,
        Rejected,
        Canceled,
        Failed,
    }

    public enum TransferError { None, Timeout, Rejected, Integrity, DiskFull, Io, PeerGone, Busy }

    /// <summary>Immutable progress snapshot — safe to hand to the UI thread.</summary>
    public sealed record TransferSnapshot(
        Guid Id, string PeerFingerprint, TransferDirection Direction, string FileName, long Size,
        long Done, double BytesPerSecond, TransferState State, TransferError Error, string? Detail,
        string? LocalPath, long ResumedFrom, int Reconnects);

    /// <summary>
    /// Consent-first, self-resuming, end-to-end verified file transfer.
    ///
    ///   Sender                                   Receiver
    ///   ── FileOffer {id, name, size, versionKey} ─▶   Accept / Decline card
    ///   ◀─ FileAccept {id, offset} ──────────────────   offset = length of the version-bound .part
    ///   ── FileChunk {id, offset, data} × N ───────▶   written only when offset == bytes held
    ///   ◀─ FileAccept {id, held}   (resync) ───────    on a gap: "rewind to here"
    ///   ── FileComplete {id, SHA-256} ─────────────▶   compare, then rename .part
    ///   ◀─ FileResult {id, OK | mismatch} ─────────
    ///
    /// No data moves before consent; .part is bound to the file version, not just the name;
    /// absolute offsets make writes idempotent; reconnection is transparent and never re-asks
    /// the user; the whole-file hash is computed while streaming (no second read).
    /// </summary>
    public sealed class FileTransferService : IDisposable
    {
        // 128 KB: header, type byte, GCM tag and chunk header add 46 B (0.04 %); chat waits behind at most one chunk.
        public const int ChunkSize = 128 * 1024;
        private const int ChunkHeader = 16 + 8;
        private static readonly TimeSpan OfferTimeout = TimeSpan.FromMinutes(3);
        private static readonly TimeSpan ResumeAcceptTimeout = TimeSpan.FromSeconds(20);
        private static readonly TimeSpan ResultTimeout = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan ReconnectWindow = TimeSpan.FromMinutes(3);
        private const int ProgressIntervalMs = 150;
        private const int MaxPendingOffersPerPeer = 16;

        private static readonly PacketType[] FileTypes =
        {
            PacketType.FileOffer, PacketType.FileAccept, PacketType.FileReject, PacketType.FileChunk,
            PacketType.FileComplete, PacketType.FileCancel, PacketType.FileResult,
        };

        private enum RejectReason : byte { User = 0, DiskFull = 1, Busy = 2, Invalid = 3 }
        private enum ResultStatus : byte { Ok = 0, HashMismatch = 1, IoError = 2 }

        private sealed record OfferMsg(Guid Id, string Name, long Size, string ContentKey, bool Resume);
        private sealed record AcceptMsg(Guid Id, long Offset);

        private readonly MessagingService _msg;
        public string SaveFolder { get; }

        private readonly ConcurrentDictionary<Guid, Outgoing> _out = new();
        private readonly ConcurrentDictionary<Guid, Incoming> _in = new();
        private readonly ConcurrentDictionary<Guid, string> _completedIncoming = new(); // id → sender fingerprint
        private readonly CancellationTokenSource _cts = new();

        public event Action<TransferSnapshot>? Updated;

        private abstract class TransferBase
        {
            public required Guid Id { get; init; }
            public required string PeerFp { get; init; }
            public required string FileName { get; init; }
            public required long Size { get; init; }
            public TransferState State;
            public TransferError Error;
            public string? Detail;
            public string? LocalPath;
            public long Done;
            public long ResumedFrom = -1;
            public int Reconnects;

            public long LastReportTick;   // EWMA speed meter
            public long LastReportBytes;
            public double Speed;
        }

        private sealed class Outgoing : TransferBase
        {
            public required string Path { get; init; }
            public required string ContentKey { get; init; }
            public readonly CancellationTokenSource Cts = new();
            public volatile TaskCompletionSource<long>? AcceptTcs;
            public volatile TaskCompletionSource<ResultStatus>? ResultTcs;
            public long SeekRequest = -1;
            public bool EverAccepted;
            public bool CanceledByPeer;
            public IncrementalHash Hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            public long HashedUpTo;
        }

        private sealed class Incoming : TransferBase
        {
            public required OfferMsg Offer { get; init; }
            public required string PartPath { get; init; }
            public readonly SemaphoreSlim Lock = new(1, 1);
            public FileStream? Stream;
            public IncrementalHash? Hash;
            public bool Consented;
            public long LastResyncAt = -1;
        }

        public FileTransferService(MessagingService msg, string saveFolder)
        {
            _msg = msg;
            SaveFolder = saveFolder;
            Directory.CreateDirectory(SaveFolder);
            _msg.RegisterHandler(HandleFrameAsync, FileTypes);
            _msg.SessionLost += OnSessionLost;
            _ = Task.Run(CleanupStalePartFiles);
        }

        // ==================================================================
        //  Sender
        // ==================================================================

        public Guid StartSend(string peerFp, string filePath)
        {
            var fi = new FileInfo(filePath);
            if (!fi.Exists) throw new FileNotFoundException(filePath);

            // Version key: a different content (size / mtime) gets a different .part on the receiver.
            string contentKey = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
                $"{fi.Name}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}")), 0, 12);

            var t = new Outgoing
            {
                Id = Guid.NewGuid(), PeerFp = peerFp, FileName = fi.Name, Size = fi.Length,
                Path = fi.FullName, ContentKey = contentKey, State = TransferState.Offering,
            };
            _out[t.Id] = t;
            Report(t, force: true);
            _ = Task.Run(() => RunSendAsync(t));
            return t.Id;
        }

        private async Task RunSendAsync(Outgoing t)
        {
            CancellationToken ct = t.Cts.Token;
            DateTime lastAlive = DateTime.UtcNow;
            try
            {
                for (int attempt = 0; ; attempt++)
                {
                    try
                    {
                        await SendOnceAsync(t, resume: t.EverAccepted, ct).ConfigureAwait(false);
                        return;
                    }
                    catch (Exception ex) when (IsTransient(ex) && t.EverAccepted && !ct.IsCancellationRequested)
                    {
                        // Link lost after consent: reconnect and resume silently (exponential backoff).
                        if (t.Done > 0 && t.State == TransferState.Transferring) lastAlive = DateTime.UtcNow;
                        if (DateTime.UtcNow - lastAlive > ReconnectWindow)
                            throw new TransferException(TransferError.PeerGone, ex.Message);

                        t.State = TransferState.Reconnecting;
                        t.Reconnects++;
                        t.Detail = ex.Message;
                        t.Speed = 0;
                        Report(t, force: true);
                        await Task.Delay(Math.Min(1000 * (1 << Math.Min(attempt, 3)), 8000), ct).ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                if (!t.CanceledByPeer) _ = SendSafe(t.PeerFp, PacketType.FileCancel, t.Id.ToByteArray());
                t.State = TransferState.Canceled;
                t.Detail = t.CanceledByPeer ? "peer" : null;
            }
            catch (TransferException tex)
            {
                if (tex.Error == TransferError.Timeout)
                    _ = SendSafe(t.PeerFp, PacketType.FileCancel, t.Id.ToByteArray()); // withdraw the offer
                t.State = tex.Error == TransferError.Rejected ? TransferState.Rejected : TransferState.Failed;
                t.Error = tex.Error;
                t.Detail = tex.Message;
            }
            catch (Exception ex)
            {
                t.State = TransferState.Failed;
                t.Error = IsTransient(ex) ? TransferError.PeerGone : TransferError.Io;
                t.Detail = ex.Message;
            }
            finally
            {
                t.Speed = 0;
                Report(t, force: true);
                _out.TryRemove(t.Id, out _);
                t.Hash.Dispose();
                t.Cts.Dispose();
            }
        }

        private async Task SendOnceAsync(Outgoing t, bool resume, CancellationToken ct)
        {
            // ---- 1. Offer and wait for consent ----
            var acceptTcs = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
            t.AcceptTcs = acceptTcs;
            Interlocked.Exchange(ref t.SeekRequest, -1);

            var offer = new OfferMsg(t.Id, t.FileName, t.Size, t.ContentKey, resume);
            await _msg.SendAsync(t.PeerFp, PacketType.FileOffer, JsonSerializer.SerializeToUtf8Bytes(offer), ct).ConfigureAwait(false);
            if (!resume) { t.State = TransferState.Offering; Report(t, force: true); }

            long offset;
            try
            {
                offset = await acceptTcs.Task.WaitAsync(resume ? ResumeAcceptTimeout : OfferTimeout, ct).ConfigureAwait(false);
            }
            catch (TimeoutException) when (!resume)
            {
                throw new TransferException(TransferError.Timeout, "no response");
            }

            if (offset < 0)
            {
                throw (RejectReason)(-offset - 1) switch
                {
                    RejectReason.DiskFull => new TransferException(TransferError.DiskFull, "receiver disk full"),
                    RejectReason.Busy => new TransferException(TransferError.Busy, "busy"),
                    _ => new TransferException(TransferError.Rejected, "rejected"),
                };
            }
            offset = Math.Clamp(offset, 0, t.Size);
            t.EverAccepted = true;
            if (t.ResumedFrom < 0) t.ResumedFrom = offset;

            // ---- 2. Stream chunks ----
            await using var fs = new FileStream(t.Path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, bufferSize: 0, FileOptions.Asynchronous | FileOptions.SequentialScan);

            long pos = offset;
            await HashUpToAsync(t, fs, pos, ct).ConfigureAwait(false); // resume: hash the prefix the receiver already holds
            t.Done = pos;
            t.State = TransferState.Transferring;
            t.LastReportTick = Environment.TickCount64;
            t.LastReportBytes = pos;
            Report(t, force: true);

            while (true)
            {
                while (pos < t.Size)
                {
                    ct.ThrowIfCancellationRequested();
                    long seek = Interlocked.Exchange(ref t.SeekRequest, -1);
                    if (seek >= 0 && seek <= t.Size && seek != pos)
                    {
                        pos = seek; // receiver resync: content at an offset never changes
                        await HashUpToAsync(t, fs, pos, ct).ConfigureAwait(false);
                    }

                    int want = (int)Math.Min(ChunkSize, t.Size - pos);
                    byte[] buf = ArrayPool<byte>.Shared.Rent(ChunkHeader + want);
                    int read;
                    try
                    {
                        t.Id.TryWriteBytes(buf.AsSpan(0, 16));
                        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(16, 8), pos);
                        fs.Position = pos;
                        read = await fs.ReadAsync(buf.AsMemory(ChunkHeader, want), ct).ConfigureAwait(false);
                        if (read <= 0) throw new IOException("Source file shrank during transfer");

                        if (pos + read > t.HashedUpTo)
                        {
                            int skip = (int)Math.Max(0, t.HashedUpTo - pos);
                            t.Hash.AppendData(buf, ChunkHeader + skip, read - skip);
                            t.HashedUpTo = pos + read;
                        }
                    }
                    catch
                    {
                        ArrayPool<byte>.Shared.Return(buf);
                        throw;
                    }

                    await _msg.SendBulkAsync(t.PeerFp, PacketType.FileChunk, buf, ChunkHeader + read, ct).ConfigureAwait(false); // buf ownership moves
                    pos += read;
                    t.Done = pos;
                    Report(t);
                }

                // ---- 3. Complete and wait for the receiver's SHA-256 verdict ----
                byte[] hash = t.Hash.GetCurrentHash();
                var resultTcs = new TaskCompletionSource<ResultStatus>(TaskCreationOptions.RunContinuationsAsynchronously);
                t.ResultTcs = resultTcs;
                byte[] complete = new byte[16 + 32];
                t.Id.TryWriteBytes(complete);
                hash.CopyTo(complete, 16);
                await _msg.SendAsync(t.PeerFp, PacketType.FileComplete, complete, ct).ConfigureAwait(false);

                t.State = TransferState.Verifying;
                t.Speed = 0;
                Report(t, force: true);

                var deadline = Task.Delay(ResultTimeout, ct);
                while (!resultTcs.Task.IsCompleted)
                {
                    if (Interlocked.Read(ref t.SeekRequest) >= 0) break; // receiver reports a gap
                    var w = await Task.WhenAny(resultTcs.Task, deadline, Task.Delay(100, ct)).ConfigureAwait(false);
                    if (w == deadline) throw new TimeoutException("receiver did not confirm");
                }
                if (!resultTcs.Task.IsCompleted)
                {
                    t.State = TransferState.Transferring;
                    continue;
                }

                ResultStatus status = await resultTcs.Task.ConfigureAwait(false);
                if (status == ResultStatus.HashMismatch) throw new TransferException(TransferError.Integrity, "SHA-256 mismatch");
                if (status != ResultStatus.Ok) throw new TransferException(TransferError.Io, "receiver I/O error");

                t.State = TransferState.Completed;
                t.Detail = Convert.ToHexString(hash);
                return;
            }
        }

        /// <summary>Hashes [HashedUpTo, target) when resuming mid-file.</summary>
        private static async Task HashUpToAsync(Outgoing t, FileStream fs, long target, CancellationToken ct)
        {
            if (t.HashedUpTo >= target) return;
            byte[] buf = ArrayPool<byte>.Shared.Rent(1 << 20);
            try
            {
                fs.Position = t.HashedUpTo;
                while (t.HashedUpTo < target)
                {
                    int n = await fs.ReadAsync(buf.AsMemory(0, (int)Math.Min(buf.Length, target - t.HashedUpTo)), ct).ConfigureAwait(false);
                    if (n <= 0) throw new IOException("Source file is shorter than expected");
                    t.Hash.AppendData(buf, 0, n);
                    t.HashedUpTo += n;
                }
            }
            finally { ArrayPool<byte>.Shared.Return(buf); }
        }

        private static bool IsTransient(Exception ex) => ex switch
        {
            TransferException => false,
            OperationCanceledException => false,
            IOException => true, // includes PeerUnavailableException
            SocketException => true,
            TimeoutException => true,
            ObjectDisposedException => true,
            AggregateException ae => ae.InnerExceptions.All(IsTransient),
            _ => false,
        };

        // ==================================================================
        //  Receiver
        // ==================================================================

        public Task AcceptAsync(Guid id) => Task.Run(async () =>
        {
            if (!_in.TryGetValue(id, out var t) || t.State != TransferState.AwaitingDecision) return;
            t.Consented = true;
            await BeginReceiveAsync(t).ConfigureAwait(false);
        });

        public Task RejectAsync(Guid id) => Task.Run(async () =>
        {
            if (!_in.TryRemove(id, out var t)) return;
            t.State = TransferState.Rejected;
            Report(t, force: true);
            await SendSafe(t.PeerFp, PacketType.FileReject, RejectPayload(id, RejectReason.User)).ConfigureAwait(false);
        });

        /// <summary>Cancels either direction; the .part is kept so a later resend resumes.</summary>
        public void Cancel(Guid id)
        {
            if (_out.TryGetValue(id, out var o))
            {
                try { o.Cts.Cancel(); } catch (ObjectDisposedException) { }
                o.AcceptTcs?.TrySetCanceled();
                return;
            }
            if (_in.TryRemove(id, out var t))
            {
                _ = Task.Run(async () =>
                {
                    await CloseStreamAsync(t).ConfigureAwait(false);
                    t.State = TransferState.Canceled;
                    t.Speed = 0;
                    Report(t, force: true);
                    await SendSafe(t.PeerFp, PacketType.FileCancel, id.ToByteArray()).ConfigureAwait(false);
                });
            }
        }

        private async Task BeginReceiveAsync(Incoming t)
        {
            await t.Lock.WaitAsync().ConfigureAwait(false);
            try
            {
                await CloseStreamAsyncLocked(t).ConfigureAwait(false);

                if (_in.Values.Any(o => o != t && o.PartPath == t.PartPath && o.Stream is not null)) // same file offered twice concurrently
                {
                    _in.TryRemove(t.Id, out _);
                    t.State = TransferState.Failed; t.Error = TransferError.Busy;
                    Report(t, force: true);
                    _ = SendSafe(t.PeerFp, PacketType.FileReject, RejectPayload(t.Id, RejectReason.Busy));
                    return;
                }

                long offset = File.Exists(t.PartPath) ? new FileInfo(t.PartPath).Length : 0;
                if (offset > t.Size) { File.Delete(t.PartPath); offset = 0; }

                if (!HasFreeSpace(t.Size - offset))
                {
                    _in.TryRemove(t.Id, out _);
                    t.State = TransferState.Failed; t.Error = TransferError.DiskFull;
                    Report(t, force: true);
                    _ = SendSafe(t.PeerFp, PacketType.FileReject, RejectPayload(t.Id, RejectReason.DiskFull));
                    return;
                }

                // Re-hash the held prefix so the final comparison covers the whole file.
                t.Hash?.Dispose();
                t.Hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                if (offset > 0)
                {
                    t.State = TransferState.Preparing;
                    t.Done = offset;
                    Report(t, force: true);
                    await using var rs = new FileStream(t.PartPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                        1 << 20, FileOptions.Asynchronous | FileOptions.SequentialScan);
                    byte[] buf = ArrayPool<byte>.Shared.Rent(1 << 20);
                    try
                    {
                        int n;
                        while ((n = await rs.ReadAsync(buf.AsMemory(0, 1 << 20)).ConfigureAwait(false)) > 0)
                            t.Hash.AppendData(buf, 0, n);
                    }
                    finally { ArrayPool<byte>.Shared.Return(buf); }
                }

                t.Stream = new FileStream(t.PartPath, FileMode.Append, FileAccess.Write, FileShare.Read, bufferSize: 0, FileOptions.Asynchronous);
                t.Done = offset;
                if (t.ResumedFrom < 0) t.ResumedFrom = offset;
                t.LastResyncAt = -1;
                t.State = TransferState.Transferring;
                t.LastReportTick = Environment.TickCount64;
                t.LastReportBytes = offset;
                Report(t, force: true);

                _ = SendSafe(t.PeerFp, PacketType.FileAccept, JsonSerializer.SerializeToUtf8Bytes(new AcceptMsg(t.Id, offset)));
            }
            catch (Exception ex)
            {
                _in.TryRemove(t.Id, out _);
                await CloseStreamAsyncLocked(t).ConfigureAwait(false);
                t.State = TransferState.Failed; t.Error = TransferError.Io; t.Detail = ex.Message;
                Report(t, force: true);
                _ = SendSafe(t.PeerFp, PacketType.FileCancel, t.Id.ToByteArray());
            }
            finally { t.Lock.Release(); }
        }

        private bool HasFreeSpace(long needed)
        {
            try
            {
                string? root = Path.GetPathRoot(Path.GetFullPath(SaveFolder));
                return string.IsNullOrEmpty(root) || new DriveInfo(root).AvailableFreeSpace >= needed + 16 * 1024 * 1024;
            }
            catch { return true; } // network drive / unknown: attempt anyway
        }

        private string PartPathFor(string peerFp, OfferMsg offer, string safeName)
        {
            string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
                $"{peerFp}|{offer.ContentKey}|{offer.Name}|{offer.Size}")), 0, 6);
            return Path.Combine(SaveFolder, $"{safeName}.{key.ToLowerInvariant()}.part");
        }

        /// <summary>
        /// Remote names are untrusted: strip paths (traversal), bidi/format characters (extension spoofing),
        /// invalid characters and DOS device names.
        /// </summary>
        internal static string SanitizeFileName(string name)
        {
            name = TextGuard.SafeLabel(Path.GetFileName(name.Replace('\\', '/').Split('/').Last()), 255);
            foreach (char c in Path.GetInvalidFileNameChars()) name = name.Replace(c, '_');
            name = name.Trim().TrimEnd('.');
            string stem = Path.GetFileNameWithoutExtension(name).ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" ||
                (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && char.IsDigit(stem[3])))
                name = "_" + name;
            if (name.Length > 180) name = name[..140] + "~" + name[^20..];
            return string.IsNullOrWhiteSpace(name) ? "unnamed" : name;
        }

        // ==================================================================
        //  Inbound frames (awaited by the reader loop → natural backpressure)
        // ==================================================================

        private ValueTask HandleFrameAsync(string fp, PacketType type, ReadOnlyMemory<byte> payload)
        {
            switch (type)
            {
                case PacketType.FileOffer: HandleOffer(fp, payload); break;
                case PacketType.FileAccept: HandleAccept(fp, payload); break;
                case PacketType.FileReject: HandleReject(fp, payload.Span); break;
                case PacketType.FileChunk: return HandleChunkAsync(fp, payload);
                case PacketType.FileComplete: return HandleCompleteAsync(fp, payload);
                case PacketType.FileCancel: HandleCancel(fp, payload.Span); break;
                case PacketType.FileResult: HandleResult(fp, payload.Span); break;
            }
            return ValueTask.CompletedTask;
        }

        private void HandleOffer(string fp, ReadOnlyMemory<byte> payload)
        {
            OfferMsg? offer;
            try { offer = JsonSerializer.Deserialize<OfferMsg>(payload.Span); }
            catch (JsonException) { return; }
            if (offer is null || offer.Id == Guid.Empty || offer.Size < 0 ||
                string.IsNullOrWhiteSpace(offer.Name) || offer.Name.Length > 1024 || (offer.ContentKey?.Length ?? 0) > 64)
                return;

            // Already completed (link dropped while confirming): tell the sender nothing is missing.
            if (_completedIncoming.TryGetValue(offer.Id, out string? doneFp) && doneFp == fp)
            {
                _ = SendSafe(fp, PacketType.FileAccept, JsonSerializer.SerializeToUtf8Bytes(new AcceptMsg(offer.Id, offer.Size)));
                return;
            }

            if (_in.TryGetValue(offer.Id, out var existing))
            {
                if (existing.PeerFp != fp) return; // id collision from another identity
                if (existing.Consented)
                {
                    existing.Reconnects++;          // sender is back; consent already given
                    _ = Task.Run(() => BeginReceiveAsync(existing));
                }
                return;
            }

            if (_in.Values.Count(x => x.PeerFp == fp && x.State == TransferState.AwaitingDecision) >= MaxPendingOffersPerPeer)
            {
                _ = SendSafe(fp, PacketType.FileReject, RejectPayload(offer.Id, RejectReason.Busy)); // offer flood
                return;
            }

            string safe = SanitizeFileName(offer.Name);
            var t = new Incoming
            {
                Id = offer.Id, PeerFp = fp, FileName = safe, Size = offer.Size,
                Offer = offer with { ContentKey = offer.ContentKey ?? "" },
                PartPath = PartPathFor(fp, offer, safe), State = TransferState.AwaitingDecision,
            };
            try { if (File.Exists(t.PartPath)) t.ResumedFrom = Math.Min(new FileInfo(t.PartPath).Length, t.Size); }
            catch { }
            t.Done = Math.Max(0, t.ResumedFrom);
            _in[t.Id] = t;
            Report(t, force: true);
        }

        private void HandleAccept(string fp, ReadOnlyMemory<byte> payload)
        {
            AcceptMsg? m;
            try { m = JsonSerializer.Deserialize<AcceptMsg>(payload.Span); }
            catch (JsonException) { return; }
            if (m is null || !_out.TryGetValue(m.Id, out var t) || t.PeerFp != fp) return;

            var tcs = t.AcceptTcs;
            if (tcs is not null && !tcs.Task.IsCompleted) tcs.TrySetResult(m.Offset);
            else Interlocked.Exchange(ref t.SeekRequest, m.Offset); // mid-transfer resync
        }

        private void HandleReject(string fp, ReadOnlySpan<byte> p)
        {
            if (p.Length < 16) return;
            var id = new Guid(p[..16]);
            byte reason = p.Length > 16 ? p[16] : (byte)0;
            if (_out.TryGetValue(id, out var t) && t.PeerFp == fp) t.AcceptTcs?.TrySetResult(-1 - reason);
        }

        private async ValueTask HandleChunkAsync(string fp, ReadOnlyMemory<byte> payload)
        {
            if (payload.Length < ChunkHeader) return;
            var id = new Guid(payload.Span[..16]);
            long off = BinaryPrimitives.ReadInt64LittleEndian(payload.Span.Slice(16, 8));
            ReadOnlyMemory<byte> data = payload[ChunkHeader..];
            if (!_in.TryGetValue(id, out var t) || t.PeerFp != fp) return;

            await t.Lock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (ResumeIfPausedLocked(t)) return;
                if (t.Stream is null || t.State != TransferState.Transferring) return;
                if (off < t.Done) return; // duplicate after a resync: idempotent drop
                if (off > t.Done)
                {
                    if (t.LastResyncAt != t.Done) // gap (data lost on a dead connection): ask once to rewind
                    {
                        t.LastResyncAt = t.Done;
                        _ = SendSafe(fp, PacketType.FileAccept, JsonSerializer.SerializeToUtf8Bytes(new AcceptMsg(id, t.Done)));
                    }
                    return;
                }
                if (off + data.Length > t.Size) return; // never exceed the accepted size (disk-fill guard)

                try { await t.Stream.WriteAsync(data).ConfigureAwait(false); }
                catch (IOException ex)
                {
                    _in.TryRemove(id, out _);
                    await CloseStreamAsyncLocked(t).ConfigureAwait(false);
                    t.State = TransferState.Failed;
                    t.Error = IsDiskFull(ex) ? TransferError.DiskFull : TransferError.Io;
                    t.Detail = ex.Message;
                    Report(t, force: true);
                    _ = SendSafe(fp, PacketType.FileCancel, id.ToByteArray());
                    return;
                }
                t.Hash!.AppendData(data.Span);
                t.Done += data.Length;
                Report(t);
            }
            finally { t.Lock.Release(); }
        }

        /// <summary>
        /// Data for a paused, consented transfer means the sender reconnected transparently:
        /// reopen the .part and resync the sender to the true offset. Caller holds t.Lock.
        /// </summary>
        private bool ResumeIfPausedLocked(Incoming t)
        {
            if (t.State != TransferState.Paused || !t.Consented) return false;
            t.State = TransferState.Preparing; // block re-triggering by the following chunks
            t.Reconnects++;
            _ = Task.Run(() => BeginReceiveAsync(t));
            return true;
        }

        private static bool IsDiskFull(IOException ex) => (ex.HResult & 0xFFFF) is 0x70 or 0x27; // ERROR_DISK_FULL / ERROR_HANDLE_DISK_FULL

        private async ValueTask HandleCompleteAsync(string fp, ReadOnlyMemory<byte> payload)
        {
            if (payload.Length < 16 + 32) return;
            var id = new Guid(payload.Span[..16]);
            byte[] expected = payload.Slice(16, 32).ToArray();

            if (_completedIncoming.TryGetValue(id, out string? doneFp) && doneFp == fp)
            {
                _ = SendSafe(fp, PacketType.FileResult, ResultPayload(id, ResultStatus.Ok));
                return;
            }
            if (!_in.TryGetValue(id, out var t) || t.PeerFp != fp) return;

            await t.Lock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (ResumeIfPausedLocked(t)) return;
                if (t.Stream is null || t.State != TransferState.Transferring) return;
                if (t.Done != t.Size) // missing tail: rewind
                {
                    _ = SendSafe(fp, PacketType.FileAccept, JsonSerializer.SerializeToUtf8Bytes(new AcceptMsg(id, t.Done)));
                    return;
                }

                t.State = TransferState.Verifying;
                t.Speed = 0;
                Report(t, force: true);
                await CloseStreamAsyncLocked(t).ConfigureAwait(false);
                byte[] actual = t.Hash!.GetHashAndReset();
                _in.TryRemove(id, out _);

                if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                {
                    try { File.Delete(t.PartPath); } catch { } // corrupt: start clean next time
                    t.State = TransferState.Failed;
                    t.Error = TransferError.Integrity;
                    Report(t, force: true);
                    _ = SendSafe(fp, PacketType.FileResult, ResultPayload(id, ResultStatus.HashMismatch));
                    return;
                }

                string finalPath = MakeUniquePath(Path.Combine(SaveFolder, t.FileName));
                File.Move(t.PartPath, finalPath);
                MarkOfTheWeb(finalPath);
                _completedIncoming[id] = fp;
                t.LocalPath = finalPath;
                t.State = TransferState.Completed;
                t.Detail = Convert.ToHexString(actual);
                Report(t, force: true);
                _ = SendSafe(fp, PacketType.FileResult, ResultPayload(id, ResultStatus.Ok));
            }
            catch (Exception ex)
            {
                _in.TryRemove(id, out _);
                t.State = TransferState.Failed; t.Error = TransferError.Io; t.Detail = ex.Message;
                Report(t, force: true);
                _ = SendSafe(fp, PacketType.FileResult, ResultPayload(id, ResultStatus.IoError));
            }
            finally { t.Lock.Release(); }
        }

        private void HandleCancel(string fp, ReadOnlySpan<byte> p)
        {
            if (p.Length < 16) return;
            var id = new Guid(p[..16]);

            if (_out.TryGetValue(id, out var o) && o.PeerFp == fp)
            {
                o.CanceledByPeer = true;
                try { o.Cts.Cancel(); } catch (ObjectDisposedException) { }
            }

            if (_in.TryGetValue(id, out var t) && t.PeerFp == fp && _in.TryRemove(id, out _))
            {
                _ = Task.Run(async () =>
                {
                    await CloseStreamAsync(t).ConfigureAwait(false);
                    t.State = TransferState.Canceled;
                    t.Detail = "peer";
                    t.Speed = 0;
                    Report(t, force: true);
                });
            }
        }

        private void HandleResult(string fp, ReadOnlySpan<byte> p)
        {
            if (p.Length < 17) return;
            var id = new Guid(p[..16]);
            if (_out.TryGetValue(id, out var t) && t.PeerFp == fp) t.ResultTcs?.TrySetResult((ResultStatus)p[16]);
        }

        /// <summary>A lost session pauses only that peer's transfers (the .part is kept).</summary>
        private void OnSessionLost(string fp, CloseReason reason)
        {
            var lost = new PeerUnavailableException("Connection lost", reason);
            foreach (var o in _out.Values.Where(o => o.PeerFp == fp))
            {
                o.AcceptTcs?.TrySetException(lost);
                o.ResultTcs?.TrySetException(lost);
            }

            foreach (var t in _in.Values.Where(t => t.PeerFp == fp))
            {
                _ = Task.Run(async () =>
                {
                    await t.Lock.WaitAsync().ConfigureAwait(false);
                    try
                    {
                        if (t.State is TransferState.Transferring or TransferState.Preparing)
                        {
                            await CloseStreamAsyncLocked(t).ConfigureAwait(false);
                            t.State = TransferState.Paused;
                            t.Speed = 0;
                            Report(t, force: true);
                        }
                    }
                    finally { t.Lock.Release(); }
                });
            }
        }

        // ==================================================================
        //  Helpers
        // ==================================================================

        private async Task CloseStreamAsync(Incoming t)
        {
            await t.Lock.WaitAsync().ConfigureAwait(false);
            try { await CloseStreamAsyncLocked(t).ConfigureAwait(false); }
            finally { t.Lock.Release(); }
        }

        private static async Task CloseStreamAsyncLocked(Incoming t)
        {
            var s = t.Stream;
            t.Stream = null;
            if (s is null) return;
            try { await s.FlushAsync().ConfigureAwait(false); } catch { }
            try { await s.DisposeAsync().ConfigureAwait(false); } catch { }
        }

        private async Task SendSafe(string fp, PacketType type, byte[] payload)
        {
            try { await _msg.SendAsync(fp, type, payload, _cts.Token).ConfigureAwait(false); }
            catch { } // dead link: the peer's own heartbeat/timeout handles it
        }

        private static byte[] RejectPayload(Guid id, RejectReason reason)
        {
            byte[] p = new byte[17];
            id.TryWriteBytes(p);
            p[16] = (byte)reason;
            return p;
        }

        private static byte[] ResultPayload(Guid id, ResultStatus status)
        {
            byte[] p = new byte[17];
            id.TryWriteBytes(p);
            p[16] = (byte)status;
            return p;
        }

        /// <summary>Throttled (≤ 7/s per transfer) progress with an EWMA speed estimate.</summary>
        private void Report(TransferBase t, bool force = false)
        {
            long now = Environment.TickCount64;
            long dt = now - t.LastReportTick;
            if (!force && dt < ProgressIntervalMs) return;

            if (dt > 0 && t.State == TransferState.Transferring)
            {
                double inst = (t.Done - t.LastReportBytes) * 1000.0 / dt;
                if (inst >= 0) t.Speed = t.Speed <= 0 ? inst : t.Speed * 0.75 + inst * 0.25;
            }
            t.LastReportTick = now;
            t.LastReportBytes = t.Done;

            var snap = new TransferSnapshot(t.Id, t.PeerFp, t is Outgoing ? TransferDirection.Send : TransferDirection.Receive,
                t.FileName, t.Size, t.Done, t.Speed, t.State, t.Error, t.Detail, t.LocalPath, Math.Max(0, t.ResumedFrom), t.Reconnects);
            try { Updated?.Invoke(snap); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[transfer event] {ex}"); }
        }

        /// <summary>
        /// Tags the file as coming from another computer (Zone.Identifier, ZoneId 3), as browsers and
        /// mail clients do: SmartScreen checks executables and Office opens documents in Protected View.
        /// </summary>
        internal static void MarkOfTheWeb(string path)
        {
            try { File.WriteAllText(path + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=hyperlan://peer\r\n"); }
            catch { } // non-NTFS volume: nothing to tag
        }

        private static string MakeUniquePath(string path)
        {
            if (!File.Exists(path)) return path;
            string dir = Path.GetDirectoryName(path)!, name = Path.GetFileNameWithoutExtension(path), ext = Path.GetExtension(path);
            for (int i = 1; ; i++)
            {
                string candidate = Path.Combine(dir, $"{name} ({i}){ext}");
                if (!File.Exists(candidate)) return candidate;
            }
        }

        /// <summary>Removes abandoned .part files older than 14 days.</summary>
        private void CleanupStalePartFiles()
        {
            try
            {
                foreach (var f in new DirectoryInfo(SaveFolder).EnumerateFiles("*.part"))
                    if (DateTime.UtcNow - f.LastWriteTimeUtc > TimeSpan.FromDays(14)) f.Delete();
            }
            catch { }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _msg.SessionLost -= OnSessionLost;
            _msg.UnregisterHandler(FileTypes);
            foreach (var o in _out.Values) { try { o.Cts.Cancel(); } catch { } }
            foreach (var t in _in.Values)
            {
                var s = t.Stream;
                t.Stream = null;
                try { s?.Dispose(); } catch { } // keep .part = resume point
            }
        }

        private sealed class TransferException : Exception
        {
            public TransferError Error { get; }
            public TransferException(TransferError error, string message) : base(message) => Error = error;
        }
    }
}
