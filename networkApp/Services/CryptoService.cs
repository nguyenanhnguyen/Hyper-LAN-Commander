using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace networkApp
{
    public enum KeyStorage { Tpm, Dpapi }

    /// <summary>
    /// Long-term device identity (ECDSA P-256). Identity is the key, never the address.
    /// Used for signing only; session secrecy comes from the ephemeral key exchange. The private
    /// key is non-exportable in TPM 2.0 when available, otherwise DPAPI-wrapped at rest;
    /// fingerprint = first 64 bits of SHA-256(SPKI).
    /// </summary>
    public sealed class CryptoService : IDisposable
    {
        private const string TpmProviderName = "Microsoft Platform Crypto Provider";
        private static readonly byte[] DpapiMagic = "HLCK2"u8.ToArray();
        private static readonly byte[] TpmMagic = "HLCT1"u8.ToArray();
        private static readonly byte[] DpapiEntropy = "Hyper-LAN Commander identity v2"u8.ToArray();

        private readonly ECDsa _identity;
        private readonly object _signLock = new();

        public byte[] PublicKey { get; }
        public string Fingerprint { get; }
        public bool IsNewIdentity { get; }
        public KeyStorage Storage { get; }

        /// <param name="preferHardware">Create new identities inside the TPM (existing keys are kept to preserve the fingerprint).</param>
        public CryptoService(string dataDir, bool preferHardware = false)
        {
            Directory.CreateDirectory(dataDir);
            string keyPath = Path.Combine(dataDir, "identity.key");

            var loaded = TryLoad(keyPath);
            if (loaded is null)
            {
                IsNewIdentity = true;
                loaded = preferHardware && TpmAvailable ? CreateInTpm(keyPath) : null;
                loaded ??= CreateSoftware(keyPath);
            }
            (_identity, Storage) = loaded.Value;
            PublicKey = _identity.ExportSubjectPublicKeyInfo();
            Fingerprint = ComputeFingerprint(PublicKey);
        }

        private static readonly Lazy<bool> TpmProbe = new(() =>
        {
            if (Environment.GetEnvironmentVariable("HLC_NO_TPM") == "1") return false;
            try
            {
                CngKey.Exists("HyperLAN.probe", new CngProvider(TpmProviderName)); // throws if the KSP is absent
                return true;
            }
            catch { return false; }
        });

        public static bool TpmAvailable => TpmProbe.Value;

        // ---------------- storage ----------------

        private static (ECDsa, KeyStorage)? TryLoad(string path)
        {
            if (!File.Exists(path)) return null;
            try
            {
                byte[] raw = File.ReadAllBytes(path);
                if (raw.AsSpan().StartsWith(TpmMagic))
                {
                    string name = Encoding.UTF8.GetString(raw, TpmMagic.Length, raw.Length - TpmMagic.Length);
                    var key = CngKey.Open(name, new CngProvider(TpmProviderName));
                    return (new ECDsaCng(key), KeyStorage.Tpm);
                }

                var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                if (raw.AsSpan().StartsWith(DpapiMagic))
                {
                    byte[] pkcs8 = ProtectedData.Unprotect(raw[DpapiMagic.Length..], DpapiEntropy, DataProtectionScope.CurrentUser);
                    try { ecdsa.ImportPkcs8PrivateKey(pkcs8, out _); }
                    finally { CryptographicOperations.ZeroMemory(pkcs8); }
                    return (ecdsa, KeyStorage.Dpapi);
                }

                ImportLegacy(raw, ecdsa);   // v1: raw PKCS#8 ECDH key — same curve, same fingerprint
                SaveSoftware(path, ecdsa);
                return (ecdsa, KeyStorage.Dpapi);
            }
            catch (Exception ex)
            {
                // Unreadable identity (other account, cleared TPM): start fresh; peers see a key-change warning.
                System.Diagnostics.Debug.WriteLine($"[Identity] cannot load: {ex.Message}");
                try { File.Copy(path, path + ".bak", overwrite: true); } catch { }
                return null;
            }
        }

        private static (ECDsa, KeyStorage)? CreateInTpm(string path)
        {
            try
            {
                string name = "HyperLAN.Identity." + Guid.NewGuid().ToString("N");
                var key = CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters
                {
                    Provider = new CngProvider(TpmProviderName),
                    KeyCreationOptions = CngKeyCreationOptions.None,
                });
                byte[] file = new byte[TpmMagic.Length + Encoding.UTF8.GetByteCount(name)];
                TpmMagic.CopyTo(file, 0);
                Encoding.UTF8.GetBytes(name, 0, name.Length, file, TpmMagic.Length);
                AtomicFile.WriteAllBytes(path, file);
                return (new ECDsaCng(key), KeyStorage.Tpm);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[Identity] TPM unavailable: {ex.Message}");
                return null;
            }
        }

        private static (ECDsa, KeyStorage) CreateSoftware(string path)
        {
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            SaveSoftware(path, key);
            return (key, KeyStorage.Dpapi);
        }

        private static void ImportLegacy(byte[] pkcs8, ECDsa key)
        {
            try { key.ImportPkcs8PrivateKey(pkcs8, out _); }
            catch (CryptographicException)
            {
                using var ecdh = ECDiffieHellman.Create();
                ecdh.ImportPkcs8PrivateKey(pkcs8, out _);
                ECParameters p = ecdh.ExportParameters(includePrivateParameters: true);
                try { key.ImportParameters(p); }
                finally { if (p.D is not null) CryptographicOperations.ZeroMemory(p.D); }
            }
        }

        private static void SaveSoftware(string path, ECDsa key)
        {
            byte[] pkcs8 = key.ExportPkcs8PrivateKey();
            try
            {
                byte[] blob = ProtectedData.Protect(pkcs8, DpapiEntropy, DataProtectionScope.CurrentUser);
                byte[] file = new byte[DpapiMagic.Length + blob.Length];
                DpapiMagic.CopyTo(file, 0);
                blob.CopyTo(file, DpapiMagic.Length);
                AtomicFile.WriteAllBytes(path, file);
            }
            finally { CryptographicOperations.ZeroMemory(pkcs8); }
        }

        /// <summary>Removes the identity, including its TPM key (used to retire test profiles).</summary>
        public static void DeleteIdentity(string dataDir)
        {
            string path = Path.Combine(dataDir, "identity.key");
            if (!File.Exists(path)) return;
            byte[] raw = File.ReadAllBytes(path);
            if (raw.AsSpan().StartsWith(TpmMagic))
            {
                string name = Encoding.UTF8.GetString(raw, TpmMagic.Length, raw.Length - TpmMagic.Length);
                try { CngKey.Open(name, new CngProvider(TpmProviderName)).Delete(); } catch { }
            }
            File.Delete(path);
        }

        // ---------------- operations ----------------

        /// <summary>ECDSA P-256 / SHA-256, IEEE P1363 (64 bytes).</summary>
        public byte[] Sign(byte[] data)
        {
            lock (_signLock)
                return _identity.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        public static bool Verify(byte[] publicKeySpki, byte[] data, ReadOnlySpan<byte> signature)
        {
            try
            {
                using var key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
                return key.KeySize == 256 &&
                       key.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            catch (CryptographicException) { return false; }
        }

        public static bool IsValidIdentityKey(byte[] spki)
        {
            try
            {
                using var key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(spki, out int read);
                return read == spki.Length && key.KeySize == 256;
            }
            catch { return false; }
        }

        public static string ComputeFingerprint(byte[] publicKeyInfo)
        {
            byte[] h = SHA256.HashData(publicKeyInfo);
            return $"{h[0]:X2}{h[1]:X2}-{h[2]:X2}{h[3]:X2}-{h[4]:X2}{h[5]:X2}-{h[6]:X2}{h[7]:X2}";
        }

        /// <summary>
        /// Signal-style safety number: 30 digits from both identity keys (order-independent),
        /// 5200 SHA-512 iterations against brute-force key grinding.
        /// </summary>
        public static string SafetyNumber(byte[] keyA, byte[] keyB)
        {
            byte[] first = keyA, second = keyB;
            if (keyA.AsSpan().SequenceCompareTo(keyB) > 0) (first, second) = (keyB, keyA);

            byte[] hash = Encoding.ASCII.GetBytes("HLC-safety-number-v1");
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            for (int i = 0; i < 5200; i++)
            {
                sha.AppendData(hash);
                sha.AppendData(first);
                sha.AppendData(second);
                hash = sha.GetHashAndReset();
            }

            var sb = new StringBuilder();
            for (int g = 0; g < 6; g++)
            {
                ulong v = 0;
                for (int b = 0; b < 5; b++) v = (v << 8) | hash[g * 5 + b];
                if (g > 0) sb.Append(g == 3 ? "\n" : " ");
                sb.Append((v % 100000).ToString("D5"));
            }
            return sb.ToString();
        }

        /// <summary>Attack Lab only (software lab identities): simulates long-term key theft.</summary>
        internal ECParameters ExportPrivateForLab() => _identity.ExportParameters(includePrivateParameters: true);

        public void Dispose() => _identity.Dispose();
    }

    /// <summary>Write-then-rename so a crash never leaves a half-written file.</summary>
    internal static class AtomicFile
    {
        public static void WriteAllBytes(string path, byte[] data)
        {
            string tmp = path + ".tmp";
            File.WriteAllBytes(tmp, data);
            File.Move(tmp, path, overwrite: true);
        }

        public static void WriteAllText(string path, string text) => WriteAllBytes(path, Encoding.UTF8.GetBytes(text));
    }
}
