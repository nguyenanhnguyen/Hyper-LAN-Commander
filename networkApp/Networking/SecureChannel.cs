using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace networkApp
{
    /// <summary>Handshake hello — the only plaintext message; carries public values only.</summary>
    internal sealed record HelloMsg(
        string P,
        int V,
        byte[] Id,        // long-term ECDSA P-256 identity (SPKI)
        byte[] Eph,       // ephemeral ECDH P-256 (SPKI), fresh per connection
        byte[] Nonce,     // 32 random bytes
        string Name,
        int Port,
        Guid Instance,
        string[]? Kex,    // supported key-exchange suites, preference order
        byte[]? Kem);     // initiator only: ML-KEM-768 encapsulation key

    /// <summary>
    /// HLC3 handshake — SIGMA-style, modelled on TLS 1.3 hybrid key exchange
    /// (draft-ietf-tls-ecdhe-mlkem, SecP256r1MLKEM768).
    ///
    ///   I → R  Hello{IdI, EphI, NonceI, Kex, Kem=ekI}
    ///   R → I  Hello{IdR, EphR, NonceR, Kex}
    ///   R → I  Kem{ct}                         ct, ss = ML-KEM.Encaps(ekI)
    ///          th  = SHA-256(helloI ‖ helloR ‖ ct)
    ///          ikm = ECDH(EphI, EphR) ‖ ss
    ///          k_i2r, k_r2i = HKDF-SHA256(salt = th, ikm, info = suite)
    ///   I ↔ R  Sealed{Auth: ECDSA(th ‖ role)}
    ///
    /// Only ephemeral secrets feed the keys (forward secrecy). The hybrid secret stays secret as long as
    /// either primitive is unbroken. Everything negotiated is in the signed transcript, so a downgrade fails authentication.
    /// </summary>
    internal static class Handshake
    {
        public const int NonceSize = 32;
        public const string SuiteHybrid = "SecP256r1MLKEM768";
        public const string SuiteClassical = "SecP256r1";

        public sealed record Keys(byte[] InitiatorToResponder, byte[] ResponderToInitiator,
                                  byte[] Transcript, string SessionId, string Suite);

        public static string[] LocalSuites(bool allowPq) =>
            allowPq && MlKem768.IsSupported ? new[] { SuiteHybrid, SuiteClassical } : new[] { SuiteClassical };

        public static Keys Derive(ECDiffieHellman myEphemeral, byte[] theirEphemeralSpki,
                                  byte[] initiatorHello, byte[] responderHello,
                                  byte[]? kemCiphertext, byte[]? kemSecret, Action<byte[]>? labTap = null)
        {
            using var other = ECDiffieHellman.Create();
            other.ImportSubjectPublicKeyInfo(theirEphemeralSpki, out _);
            if (other.KeySize != 256) throw new CryptographicException("Ephemeral key is not P-256");

            byte[] z = myEphemeral.DeriveRawSecretAgreement(other.PublicKey);
            labTap?.Invoke((byte[])z.Clone());
            byte[] ikm = kemSecret is null ? z : Concat(z, kemSecret);
            try
            {
                return FromSecret(ikm, initiatorHello, responderHello, kemCiphertext,
                                  kemSecret is null ? SuiteClassical : SuiteHybrid);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(z);
                CryptographicOperations.ZeroMemory(ikm);
                if (kemSecret is not null) CryptographicOperations.ZeroMemory(kemSecret);
            }
        }

        /// <summary>Key schedule from the combined input keying material (also used by Attack Lab).</summary>
        internal static Keys FromSecret(byte[] ikm, byte[] initiatorHello, byte[] responderHello,
                                        byte[]? kemCiphertext, string suite)
        {
            byte[] th = TranscriptHash(initiatorHello, responderHello, kemCiphertext ?? Array.Empty<byte>());
            byte[] prk = HKDF.Extract(HashAlgorithmName.SHA256, ikm, th);
            try
            {
                byte[] i2r = HKDF.Expand(HashAlgorithmName.SHA256, prk, 32, Label($"HLC3 {suite} i2r"));
                byte[] r2i = HKDF.Expand(HashAlgorithmName.SHA256, prk, 32, Label($"HLC3 {suite} r2i"));
                return new Keys(i2r, r2i, th, Convert.ToHexString(th, 0, 6), suite);
            }
            finally { CryptographicOperations.ZeroMemory(prk); }
        }

        private static byte[] TranscriptHash(ReadOnlySpan<byte> helloI, ReadOnlySpan<byte> helloR, ReadOnlySpan<byte> kemCt)
        {
            using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            h.AppendData("HLC3-transcript"u8);
            Append(h, helloI);
            Append(h, helloR);
            Append(h, kemCt);
            return h.GetHashAndReset();

            static void Append(IncrementalHash h, ReadOnlySpan<byte> part)
            {
                Span<byte> len = stackalloc byte[4];
                BinaryPrimitives.WriteInt32BigEndian(len, part.Length);
                h.AppendData(len);
                h.AppendData(part);
            }
        }

        /// <summary>Signed data: context label ‖ role ‖ transcript (prevents reflection).</summary>
        public static byte[] AuthData(byte[] transcript, bool asInitiator)
            => Concat(Label(asInitiator ? "HLC3-auth-I" : "HLC3-auth-R"), transcript);

        private static byte[] Label(string s) => Encoding.ASCII.GetBytes(s);

        private static byte[] Concat(byte[] a, byte[] b)
        {
            var r = new byte[a.Length + b.Length];
            a.CopyTo(r, 0);
            b.CopyTo(r, a.Length);
            return r;
        }
    }

    /// <summary>
    /// One direction of a session: AES-256-GCM, implicit 64-bit counter nonce, key ratchet.
    /// The nonce never repeats; a replayed, reordered or dropped record breaks the counter and fails;
    /// <see cref="Ratchet"/> is one-way (TLS 1.3 KeyUpdate) so past traffic survives a key leak.
    /// Not thread-safe: Tx belongs to the writer loop, Rx to the reader loop.
    /// </summary>
    internal sealed class CipherState : IDisposable
    {
        private byte[] _secret;
        private AesGcm _aes;
        private ulong _counter;

        public ulong Counter => _counter;
        public int Generation { get; private set; }

        public CipherState(byte[] trafficSecret)
        {
            _secret = (byte[])trafficSecret.Clone();
            CryptographicOperations.ZeroMemory(trafficSecret);
            _aes = CreateAead(_secret);
        }

        private static AesGcm CreateAead(byte[] secret)
        {
            byte[] key = HKDF.Expand(HashAlgorithmName.SHA256, secret, 32, "HLC3 key"u8.ToArray());
            try { return new AesGcm(key, Protocol.TagSize); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        /// <summary>secret' = HKDF-Expand(secret, "key update"); the old secret is erased.</summary>
        public void Ratchet()
        {
            byte[] next = HKDF.Expand(HashAlgorithmName.SHA256, _secret, 32, "HLC3 key update"u8.ToArray());
            CryptographicOperations.ZeroMemory(_secret);
            _secret = next;
            _aes.Dispose();
            _aes = CreateAead(_secret);
            _counter = 0;
            Generation++;
        }

        private void NextNonce(Span<byte> nonce)
        {
            nonce[..4].Clear();
            BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], _counter);
            _counter = checked(_counter + 1);
        }

        public void SealInPlace(Span<byte> data, Span<byte> tag, ReadOnlySpan<byte> aad)
        {
            Span<byte> nonce = stackalloc byte[12];
            NextNonce(nonce);
            _aes.Encrypt(nonce, data, data, tag, aad);
        }

        /// <summary>Throws AuthenticationTagMismatchException on any tampering.</summary>
        public void OpenInPlace(Span<byte> data, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> aad)
        {
            Span<byte> nonce = stackalloc byte[12];
            NextNonce(nonce);
            _aes.Decrypt(nonce, data, tag, data, aad);
        }

        public void Dispose()
        {
            _aes.Dispose();
            CryptographicOperations.ZeroMemory(_secret);
        }
    }
}
