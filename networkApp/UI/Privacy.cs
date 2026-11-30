using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows.Data;

namespace networkApp
{
    /// <summary>User preferences shared by every profile on this machine (%AppData%\HyperLAN\settings.json).</summary>
    public sealed class AppSettings
    {
        public bool PrivacyOnStartup { get; set; }
        public bool HideAddresses { get; set; } = true;
        public bool HideMacs { get; set; } = true;
        public bool HideIdentities { get; set; } = true;
        public bool HideNetworkNames { get; set; } = true;
        public bool HideDeviceNames { get; set; }
        public bool PrivacyInReports { get; set; } = true;
        public bool FlashTaskbar { get; set; } = true;

        private static readonly string FilePath = Path.Combine(AppProfile.RootDataDir, "settings.json");
        private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

        public static AppSettings Current { get; private set; } = new();

        public static void Load()
        {
            try
            {
                if (File.Exists(FilePath))
                    Current = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new();
            }
            catch { Current = new(); } // a corrupt file falls back to defaults
        }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
                File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Json));
            }
            catch { }
        }
    }

    /// <summary>
    /// Privacy mode for screenshots and screen sharing. Masking is applied only where text is displayed
    /// (or exported); the underlying data is never altered, so copy, connect and verify keep working.
    /// Addresses, MACs and fingerprints are replaced by session aliases such as IP-7C1E: an HMAC under a key
    /// generated at startup. No part of the real value is shown, the same value keeps the same alias within
    /// a session (rows stay distinguishable), and screenshots from different sessions cannot be linked.
    /// </summary>
    public static class Privacy
    {
        private const string Dot = "•";
        private const string Hidden = "••••••";

        private static byte[] _aliasKey = RandomNumberGenerator.GetBytes(32);

        /// <summary>Tests use a fixed key so aliases are deterministic.</summary>
        internal static void SetAliasKeyForTests(byte[] key) => _aliasKey = key;

        private static string Alias(string kind, string canonical)
        {
            byte[] h = HMACSHA256.HashData(_aliasKey, Encoding.UTF8.GetBytes(kind + "|" + canonical));
            return $"{kind}-{Convert.ToHexString(h, 0, 2)}";
        }

        public static bool Enabled { get; private set; }
        public static event Action? Changed;

        private static AppSettings S => AppSettings.Current;

        public static void Initialize() => Enabled = S.PrivacyOnStartup;

        public static void Set(bool enabled)
        {
            Enabled = enabled;
            Changed?.Invoke();
        }

        /// <summary>Call after a category checkbox changes so open views re-render.</summary>
        public static void NotifySettingsChanged() => Changed?.Invoke();

        // ---- Values that no pattern can recognise (device, Wi-Fi and host names) ----

        private static readonly object Gate = new();
        private static readonly HashSet<string> DeviceNames = new(StringComparer.Ordinal);
        private static readonly HashSet<string> NetworkNames = new(StringComparer.Ordinal);
        private static Regex? _deviceRx, _networkRx;

        public static void RegisterDeviceName(string? name) => Register(DeviceNames, name, ref _deviceRx);
        public static void RegisterNetworkName(string? name) => Register(NetworkNames, name, ref _networkRx);

        private static void Register(HashSet<string> set, string? value, ref Regex? rx)
        {
            value = value?.Trim();
            if (string.IsNullOrEmpty(value) || value.Length < 2) return;
            lock (Gate)
            {
                if (!set.Add(value)) return;
                string alt = string.Join("|", set.OrderByDescending(s => s.Length).Select(Regex.Escape));
                rx = new Regex($@"(?<![\w])(?:{alt})(?![\w])", RegexOptions.CultureInvariant);
            }
        }

        // ---- Patterns ----

        // A trailing full stop ends a sentence; only ".digit" means a longer dotted number such as a version.
        private static readonly Regex Ipv4Rx = new(@"(?<!\d)(?<!\d\.)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d)(?!\.\d)", RegexOptions.Compiled);
        private static readonly Regex Ipv6Rx = new(@"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\d+)?(?![\w:])", RegexOptions.Compiled);
        private static readonly Regex MacRx = new(@"(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}([-:])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}(?![0-9A-Fa-f:-])", RegexOptions.Compiled);
        private static readonly Regex FingerprintRx = new(@"(?<![0-9A-Za-z-])[0-9A-F]{4}-[0-9A-F]{4}(?:-[0-9A-F]{4}){0,2}(?![0-9A-Za-z-])", RegexOptions.Compiled);
        // A port after an aliased address is part of the endpoint, so it is hidden too.
        private static readonly Regex AliasPortRx = new(@"(?<=\bIP-[0-9A-F]{4}\]?):\d{1,5}\b", RegexOptions.Compiled);

        /// <summary>Masks every enabled category in free text. Returns the input unchanged when privacy mode is off.</summary>
        public static string Mask(string? text)
        {
            if (string.IsNullOrEmpty(text) || !Enabled) return text ?? "";
            string s = text;
            // MACs first: a colon-separated MAC would otherwise be read as an IPv6 fragment.
            if (S.HideMacs)
                s = MacRx.Replace(s, m => Alias("MAC", Regex.Replace(m.Value, "[-:]", "").ToUpperInvariant()));
            if (S.HideAddresses)
            {
                s = Ipv4Rx.Replace(s, MaskIpv4);
                s = Ipv6Rx.Replace(s, MaskIpv6);
                s = AliasPortRx.Replace(s, ":" + new string('•', 5));
            }
            // The short form (2 groups) and the full form (4 groups) of one fingerprint share an alias.
            if (S.HideIdentities) s = FingerprintRx.Replace(s, m => Alias("ID", m.Value[..9]));
            Regex? dev, net;
            lock (Gate) { dev = _deviceRx; net = _networkRx; }
            if (S.HideNetworkNames && net is not null) s = net.Replace(s, _ => Hidden);
            if (S.HideDeviceNames && dev is not null) s = dev.Replace(s, m => MaskName(m.Value));
            return s;
        }

        /// <summary>A device name on its own (sidebar, chat header).</summary>
        public static string Name(string? name)
            => Enabled && S.HideDeviceNames && !string.IsNullOrEmpty(name) ? MaskName(name) : name ?? "";

        /// <summary>Safety numbers are only meaningful when compared, so they are hidden entirely.</summary>
        public static string SafetyNumber(string number)
            => Enabled && S.HideIdentities ? Regex.Replace(number, @"\d", Dot) : number;

        /// <summary>Session IDs are hidden with the identity category.</summary>
        public static string SessionId(string id) => Enabled && S.HideIdentities ? Hidden : id;

        // Initial only, fixed length: the length of a name is a hint too.
        private static string MaskName(string name) => name[..1] + "••••";

        private static string MaskIpv4(Match m)
        {
            for (int i = 1; i <= 4; i++)
                if (!int.TryParse(m.Groups[i].Value, out int o) || o > 255) return m.Value;
            // The wildcard address means "every interface" and belongs to no one.
            if (m.Value == "0.0.0.0") return m.Value;
            return Alias("IP", IPAddress.Parse(m.Value).ToString());
        }

        private static string MaskIpv6(Match m)
        {
            string bare = m.Value.Split('%')[0];
            if (!IPAddress.TryParse(bare, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return m.Value;
            if (ip.Equals(IPAddress.IPv6Any)) return m.Value;
            return Alias("IP", ip.ToString());
        }
    }

    /// <summary>XAML hook: {Binding X, Converter={StaticResource Priv}}.</summary>
    public sealed class PrivacyConverter : IValueConverter
    {
        public object Convert(object? value, Type t, object? p, CultureInfo c) => Privacy.Mask(value?.ToString());
        public object ConvertBack(object? v, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
    }

    /// <summary>XAML hook for device names: {Binding Name, Converter={StaticResource PrivName}}.</summary>
    public sealed class PrivacyNameConverter : IValueConverter
    {
        public object Convert(object? value, Type t, object? p, CultureInfo c) => Privacy.Name(value?.ToString());
        public object ConvertBack(object? v, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
    }
}
