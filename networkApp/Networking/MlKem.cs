using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace networkApp
{
    /// <summary>
    /// ML-KEM-768 (FIPS 203) through Windows CNG (bcrypt.dll, Windows 11 24H2+ / Server 2025).
    /// Uses the OS implementation rather than a hand-written one. Where it is missing, the handshake
    /// negotiates classical ECDHE; the negotiation is covered by the signed transcript.
    /// </summary>
    internal sealed class MlKem768 : IDisposable
    {
        public const int EncapsulationKeySize = 1184;
        public const int CiphertextSize = 1088;
        public const int SharedSecretSize = 32;

        private const string Algorithm = "ML-KEM";
        private const string ParameterSetProperty = "ParameterSetName";
        private const string ParameterSet = "768";
        private const string PublicBlob = "MLKEMPUBLICBLOB";
        private const uint PublicMagic = 0x504B4C4D; // 'MLKP'

        private static readonly Lazy<IntPtr> Provider = new(OpenProvider);
        private static readonly byte[] ParameterSetUtf16 = Encoding.Unicode.GetBytes(ParameterSet + "\0");

        private IntPtr _key;

        public static bool IsSupported => Provider.Value != IntPtr.Zero;

        private MlKem768(IntPtr key) => _key = key;

        private static IntPtr OpenProvider()
        {
            try { return BCryptOpenAlgorithmProvider(out IntPtr h, Algorithm, null, 0) == 0 ? h : IntPtr.Zero; }
            catch (DllNotFoundException) { return IntPtr.Zero; }
            catch (EntryPointNotFoundException) { return IntPtr.Zero; }
        }

        /// <summary>Fresh decapsulation key pair (ephemeral, one per handshake).</summary>
        public static MlKem768 Generate()
        {
            Check(BCryptGenerateKeyPair(Provider.Value, out IntPtr key, 0, 0), "generate");
            try
            {
                Check(BCryptSetProperty(key, ParameterSetProperty, ParameterSetUtf16, ParameterSetUtf16.Length, 0), "parameter set");
                Check(BCryptFinalizeKeyPair(key, 0), "finalize");
                return new MlKem768(key);
            }
            catch { BCryptDestroyKey(key); throw; }
        }

        /// <summary>Raw FIPS 203 encapsulation key (1184 bytes).</summary>
        public byte[] ExportEncapsulationKey()
        {
            Check(BCryptExportKey(_key, IntPtr.Zero, PublicBlob, null, 0, out int size, 0), "export size");
            var blob = new byte[size];
            Check(BCryptExportKey(_key, IntPtr.Zero, PublicBlob, blob, blob.Length, out size, 0), "export");
            int cbParam = BitConverter.ToInt32(blob, 4), cbKey = BitConverter.ToInt32(blob, 8);
            if (BitConverter.ToUInt32(blob, 0) != PublicMagic || cbKey != EncapsulationKeySize)
                throw new CryptographicException("Unexpected ML-KEM blob");
            return blob.AsSpan(12 + cbParam, cbKey).ToArray();
        }

        /// <summary>Encapsulate to a peer key: returns (ciphertext, shared secret).</summary>
        public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> encapsulationKey)
        {
            if (encapsulationKey.Length != EncapsulationKeySize)
                throw new CryptographicException("Invalid ML-KEM-768 encapsulation key length");

            var blob = new byte[12 + ParameterSetUtf16.Length + EncapsulationKeySize];
            BitConverter.GetBytes(PublicMagic).CopyTo(blob, 0);
            BitConverter.GetBytes(ParameterSetUtf16.Length).CopyTo(blob, 4);
            BitConverter.GetBytes(EncapsulationKeySize).CopyTo(blob, 8);
            ParameterSetUtf16.CopyTo(blob, 12);
            encapsulationKey.CopyTo(blob.AsSpan(12 + ParameterSetUtf16.Length));

            // CNG validates the encoding (FIPS 203 modulus check) on import.
            Check(BCryptImportKeyPair(Provider.Value, IntPtr.Zero, PublicBlob, out IntPtr key, blob, blob.Length, 0), "import");
            try
            {
                var ss = new byte[SharedSecretSize];
                var ct = new byte[CiphertextSize];
                Check(BCryptEncapsulate(key, ss, ss.Length, out _, ct, ct.Length, out _, 0), "encapsulate");
                return (ct, ss);
            }
            finally { BCryptDestroyKey(key); }
        }

        /// <summary>Implicit rejection: a forged ciphertext yields an unrelated secret, never an error.</summary>
        public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
        {
            if (ciphertext.Length != CiphertextSize)
                throw new CryptographicException("Invalid ML-KEM-768 ciphertext length");
            var ss = new byte[SharedSecretSize];
            byte[] ct = ciphertext.ToArray();
            Check(BCryptDecapsulate(_key, ct, ct.Length, ss, ss.Length, out _, 0), "decapsulate");
            return ss;
        }

        public void Dispose()
        {
            if (_key == IntPtr.Zero) return;
            BCryptDestroyKey(_key);
            _key = IntPtr.Zero;
        }

        private static void Check(int status, string op)
        {
            if (status != 0) throw new CryptographicException($"ML-KEM {op} failed (0x{status:X8})");
        }

        // ---------------- bcrypt.dll ----------------
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptOpenAlgorithmProvider(out IntPtr hAlgorithm, string algId, string? implementation, int flags);
        [DllImport("bcrypt.dll")]
        private static extern int BCryptGenerateKeyPair(IntPtr hAlgorithm, out IntPtr hKey, int length, int flags);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptSetProperty(IntPtr hObject, string property, byte[] input, int cbInput, int flags);
        [DllImport("bcrypt.dll")]
        private static extern int BCryptFinalizeKeyPair(IntPtr hKey, int flags);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptExportKey(IntPtr hKey, IntPtr hExportKey, string blobType, byte[]? output, int cbOutput, out int cbResult, int flags);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptImportKeyPair(IntPtr hAlgorithm, IntPtr hImportKey, string blobType, out IntPtr hKey, byte[] input, int cbInput, int flags);
        [DllImport("bcrypt.dll")]
        private static extern int BCryptEncapsulate(IntPtr hKey, byte[] secret, int cbSecret, out int cbSecretResult, byte[] ciphertext, int cbCiphertext, out int cbCiphertextResult, int flags);
        [DllImport("bcrypt.dll")]
        private static extern int BCryptDecapsulate(IntPtr hKey, byte[] ciphertext, int cbCiphertext, byte[] secret, int cbSecret, out int cbSecretResult, int flags);
        [DllImport("bcrypt.dll")]
        private static extern int BCryptDestroyKey(IntPtr hKey);
    }
}
