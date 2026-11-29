using System;
using System.Buffers.Binary;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace networkApp
{
    /// <summary>Outer record type — the only thing an observer can classify.</summary>
    public enum RecordType : byte
    {
        Hello = 0x48,  // 'H' public handshake values
        Kem = 0x4B,    // 'K' ML-KEM ciphertext (responder → initiator, hybrid suites only)
        Sealed = 0x53, // 'S' everything else, AES-256-GCM
    }

    /// <summary>Inner packet type, carried inside the ciphertext.</summary>
    public enum PacketType : byte
    {
        Auth = 0x01,
        Text = 0x02,
        Ping = 0x03,
        Pong = 0x04,
        Bye = 0x05,
        KeyUpdate = 0x06,

        FileOffer = 0x10,
        FileAccept = 0x11,
        FileReject = 0x12,
        FileChunk = 0x13,
        FileComplete = 0x14,
        FileCancel = 0x15,
        FileResult = 0x16,

        LinkEcho = 0x20,
        LinkEchoReply = 0x21,
        LinkProbe = 0x22,
        LinkProbeEnd = 0x23,
        LinkProbeResult = 0x24,
    }

    /// <summary>
    /// Framing: [1B RecordType][4B LE body length][body].
    /// Lengths are validated before allocation; the header is authenticated as AEAD associated data.
    /// </summary>
    public static class Protocol
    {
        public const string Magic = "HLC";
        public const int Version = 3;

        public const int HeaderSize = 5;
        public const int TagSize = 16;
        public const int MaxHelloSize = 4 * 1024;
        public const int MaxRecordSize = 4 * 1024 * 1024;

        public static void WriteHeader(Span<byte> dst, RecordType type, int bodyLength)
        {
            dst[0] = (byte)type;
            BinaryPrimitives.WriteInt32LittleEndian(dst.Slice(1, 4), bodyLength);
        }

        public static async ValueTask<(RecordType Type, int Length)> ReadHeaderAsync(
            Stream stream, Memory<byte> header, CancellationToken ct)
        {
            await stream.ReadExactlyAsync(header[..HeaderSize], ct).ConfigureAwait(false);
            var type = (RecordType)header.Span[0];
            int length = BinaryPrimitives.ReadInt32LittleEndian(header.Span.Slice(1, 4));
            if (length < 0 || length > MaxRecordSize)
                throw new HlcProtocolException($"Invalid record length: {length}");
            return (type, length);
        }

        // ---------------- Inner plaintext (TLS 1.3 TLSInnerPlaintext) ----------------
        //   payload ‖ type ‖ zero padding  — type is the last non-zero byte.

        /// <summary>
        /// Padded inner-plaintext size. Control traffic is bucketed so chat, pings and
        /// signals share a few sizes; bulk records are already uniform and stay unpadded.
        /// </summary>
        public static int PaddedLength(PacketType type, int payloadLength)
        {
            int content = payloadLength + 1;
            if (type is PacketType.FileChunk or PacketType.LinkProbe) return content;
            if (content <= 64) return 64;
            if (content <= 4096) return (int)System.Numerics.BitOperations.RoundUpToPowerOf2((uint)content);
            return (content + 4095) / 4096 * 4096;
        }

        /// <summary>Locates the inner type; returns payload length. Throws on all-zero plaintext.</summary>
        public static int ParseInner(ReadOnlySpan<byte> plaintext, out PacketType type)
        {
            int i = plaintext.LastIndexOfAnyExcept((byte)0);
            if (i < 0) throw new HlcProtocolException("Empty inner plaintext");
            type = (PacketType)plaintext[i];
            return i;
        }
    }

    /// <summary>Peer violated the protocol; the connection is closed.</summary>
    public sealed class HlcProtocolException : IOException
    {
        public HlcProtocolException(string message) : base(message) { }
    }
}
