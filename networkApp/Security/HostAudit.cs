using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace networkApp.Security
{
    public sealed record AuditFinding(Severity Severity, string Title, string Detail);

    public sealed record WifiInfo(string Ssid, string Authentication, string Cipher, string Signal, string Band);

    public sealed record HostAuditReport(
        DateTime Time,
        IReadOnlyList<AuditFinding> Findings,
        IReadOnlyList<ListeningSocket> Listeners,
        IReadOnlyDictionary<string, bool?> Firewall,
        IReadOnlyList<(string Name, string Category)> Networks,
        WifiInfo? Wifi)
    {
        public int Score => Math.Max(0, 100 - Findings.Sum(f => f.Severity switch
        {
            Severity.Critical => 30, Severity.High => 15, Severity.Medium => 7, Severity.Low => 2, _ => 0,
        }));
    }

    /// <summary>
    /// Local attack-surface audit, read-only, no elevation required.
    /// Covers: listening sockets with owning process, firewall per profile, network category,
    /// Wi-Fi security, and CIS-benchmark controls that matter on a LAN (LLMNR/NBT-NS, SMBv1,
    /// SMB signing, RDP/NLA). Each finding states the risk and the fix.
    /// </summary>
    public static class HostAudit
    {
        private const string LocationBlocked = "<location-permission-required>";
        private static string P(string vi, string en) => Localization.Pick(vi, en);

        public static HostAuditReport Run()
        {
            var findings = new List<AuditFinding>();

            // ---------- Firewall ----------
            var fw = new Dictionary<string, bool?>
            {
                ["Domain"] = FirewallEnabled("DomainProfile"),
                ["Private"] = FirewallEnabled("StandardProfile"),
                ["Public"] = FirewallEnabled("PublicProfile"),
            };
            foreach (var (profile, on) in fw)
                if (on == false)
                    findings.Add(new AuditFinding(profile == "Public" ? Severity.Critical : Severity.High,
                        P($"Windows Firewall đang tắt ở profile {profile}", $"Windows Firewall is off for the {profile} profile"),
                        P("Mọi dịch vụ đang lắng nghe đều lộ cho cả mạng. Bật lại trong Windows Security → Firewall.",
                          "Every listening service is reachable by the whole network. Re-enable it in Windows Security → Firewall.")));

            // ---------- Network category ----------
            var networks = ConnectedNetworks();
            string[] publicHints = { "free", "guest", "cafe", "coffee", "hotel", "airport", "public" };
            foreach (var (name, cat) in networks)
            {
                if (cat == "Private" && publicHints.Any(h => name.Contains(h, StringComparison.OrdinalIgnoreCase)))
                    findings.Add(new AuditFinding(Severity.Medium,
                        P($"Mạng \"{name}\" đang được tin cậy (Private)", $"Network \"{name}\" is trusted (Private)"),
                        P("Tên mạng giống Wi-Fi công cộng — nên đặt Public để Windows chặn chia sẻ/khám phá.",
                          "Looks like public Wi-Fi — set it to Public so Windows blocks sharing/discovery.")));
                else if (cat == "Public")
                    findings.Add(new AuditFinding(Severity.Info,
                        P($"Mạng \"{name}\" ở chế độ Public", $"Network \"{name}\" is set to Public"),
                        P("Phù hợp cho Wi-Fi không tin cậy. Firewall có thể chặn kết nối đến của Hyper-LAN nếu app chỉ được phép ở Private.",
                          "Right for untrusted Wi-Fi. The firewall may block inbound Hyper-LAN connections if the app is only allowed on Private.")));
            }

            // ---------- Wi-Fi ----------
            var wifi = WifiStatus();
            if (wifi?.Authentication == LocationBlocked)
            {
                findings.Add(new AuditFinding(Severity.Info,
                    P("Không đọc được cấu hình bảo mật Wi-Fi", "Wi-Fi security settings unavailable"),
                    P("Windows 11 24H2+ yêu cầu quyền Vị trí cho netsh wlan: Settings → Privacy & security → Location.",
                      "Windows 11 24H2+ requires Location access for netsh wlan: Settings → Privacy & security → Location.")));
                wifi = null;
            }
            if (wifi is not null)
            {
                string a = wifi.Authentication.ToUpperInvariant(), c = wifi.Cipher.ToUpperInvariant();
                if (a.Contains("OPEN") || c == "NONE")
                    findings.Add(new AuditFinding(Severity.Critical,
                        P($"Wi-Fi \"{wifi.Ssid}\" không mã hóa", $"Wi-Fi \"{wifi.Ssid}\" is unencrypted"),
                        P("Ai trong tầm sóng cũng bắt được gói tin. Lưu lượng Hyper-LAN được mã hóa đầu-cuối; lưu lượng của ứng dụng khác có thể không.",
                          "Anyone in range can capture traffic. Hyper-LAN traffic is end-to-end encrypted; other applications' traffic may not be.")));
                else if (c.Contains("WEP") || a.Contains("WEP"))
                    findings.Add(new AuditFinding(Severity.Critical, "WEP",
                        P("WEP bị bẻ trong vài phút (FMS/PTW). Chuyển sang WPA2/WPA3.", "WEP is crackable in minutes (FMS/PTW). Switch to WPA2/WPA3.")));
                else if (c.Contains("TKIP"))
                    findings.Add(new AuditFinding(Severity.High, "WPA-TKIP",
                        P("TKIP đã lỗi thời — cấu hình router dùng AES/CCMP.", "TKIP is deprecated — configure the router for AES/CCMP.")));
                else if (a.Contains("WPA2") && !a.Contains("WPA3"))
                    findings.Add(new AuditFinding(Severity.Low, "WPA2-PSK",
                        P("Mật khẩu yếu có thể bị dò offline từ handshake bắt được. WPA3-SAE chống được.",
                          "Weak passphrases can be cracked offline from a captured handshake. WPA3-SAE prevents this.")));
            }

            // ---------- Listening sockets ----------
            var listeners = NetNative.GetListeners();
            bool fwOn = fw.Values.All(v => v != false);
            foreach (var l in listeners.Where(l => l.Protocol.StartsWith("TCP") && l.IsExposed).GroupBy(l => l.Port).Select(g => g.First()))
            {
                var info = Knowledge.Describe(l.Port);
                if (info.Service == "?" || info.Risk < Severity.Medium) continue;
                var sev = fwOn ? (Severity)Math.Max((int)Severity.Low, (int)info.Risk - 1) : info.Risk; // firewall on → one level lower
                findings.Add(new AuditFinding(sev,
                    P($"Máy này mở {info.Service} (TCP {l.Port}) cho cả mạng", $"This machine exposes {info.Service} (TCP {l.Port})"),
                    $"{l.ProcessName} (PID {l.Pid}) · {P(info.WhyVi, info.WhyEn)}"));
            }

            // ---------- CIS controls ----------
            CheckNameResolutionPoisoning(findings);
            CheckSmb(findings, listeners.Any(l => l.Port == 445 && l.IsExposed));
            CheckRdp(findings);

            findings.Sort((x, y) => y.Severity.CompareTo(x.Severity));
            return new HostAuditReport(DateTime.Now, findings, listeners, fw, networks, wifi);
        }

        // ================= CIS-style controls =================

        /// <summary>LLMNR / NBT-NS answer "who is X?" broadcasts — Responder abuses them to capture NTLM hashes (CIS 18.5.4 / 18.6.4).</summary>
        private static void CheckNameResolutionPoisoning(List<AuditFinding> findings)
        {
            bool llmnrOff = RegInt(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") == 0;
            if (!llmnrOff)
                findings.Add(new AuditFinding(Severity.Medium,
                    P("LLMNR đang bật", "LLMNR is enabled"),
                    P("Kẻ tấn công trong LAN (Responder) trả lời giả các truy vấn tên và thu NTLM hash. Tắt qua GPO: Turn off multicast name resolution.",
                      "A LAN attacker (Responder) answers name queries and harvests NTLM hashes. Disable via GPO: Turn off multicast name resolution.")));

            int nbtEnabled = 0;
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces");
                foreach (string sub in root?.GetSubKeyNames() ?? Array.Empty<string>())
                {
                    using var k = root!.OpenSubKey(sub);
                    if (k?.GetValue("NetbiosOptions") is int v && v != 2) nbtEnabled++;
                }
            }
            catch { }
            if (nbtEnabled > 0)
                findings.Add(new AuditFinding(Severity.Low,
                    P($"NetBIOS over TCP/IP bật trên {nbtEnabled} card mạng", $"NetBIOS over TCP/IP enabled on {nbtEnabled} interface(s)"),
                    P("NBT-NS là kênh đầu độc tên thứ hai của Responder. Tắt trong IPv4 → Advanced → WINS → Disable NetBIOS.",
                      "NBT-NS is Responder's second poisoning channel. Disable in IPv4 → Advanced → WINS → Disable NetBIOS.")));
        }

        /// <summary>SMBv1 = EternalBlue/WannaCry class; unsigned SMB = NTLM relay target.</summary>
        private static void CheckSmb(List<AuditFinding> findings, bool smbListening)
        {
            bool serverDriver = RegKeyExists(@"SYSTEM\CurrentControlSet\Services\srv");
            int? smb1Param = RegInt(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
            if (serverDriver && smb1Param != 0)
                findings.Add(new AuditFinding(Severity.Critical,
                    P("SMBv1 server đang bật", "SMBv1 server is enabled"),
                    P("Giao thức của EternalBlue/WannaCry. Gỡ tính năng \"SMB 1.0/CIFS File Sharing Support\".",
                      "The protocol behind EternalBlue/WannaCry. Remove the \"SMB 1.0/CIFS File Sharing Support\" feature.")));

            if (RegKeyExists(@"SYSTEM\CurrentControlSet\Services\mrxsmb10") &&
                RegInt(@"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start") != 4)
                findings.Add(new AuditFinding(Severity.High,
                    P("SMBv1 client đang bật", "SMBv1 client is enabled"),
                    P("Máy có thể bị ép hạ cấp xuống SMBv1 khi kết nối tới server độc hại.", "The machine can be downgraded to SMBv1 by a rogue server.")));

            if (smbListening && RegInt(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature") != 1)
                findings.Add(new AuditFinding(Severity.Medium,
                    P("SMB signing không bắt buộc", "SMB signing is not required"),
                    P("Cho phép tấn công NTLM relay vào máy này. Bật \"Microsoft network server: Digitally sign communications (always)\".",
                      "Enables NTLM relay against this host. Enable \"Microsoft network server: Digitally sign communications (always)\".")));
        }

        private static void CheckRdp(List<AuditFinding> findings)
        {
            if (RegInt(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections") != 0) return;
            bool nla = RegInt(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication") == 1;
            findings.Add(nla
                ? new AuditFinding(Severity.Low, P("Remote Desktop đang bật (có NLA)", "Remote Desktop enabled (NLA on)"),
                    P("Giới hạn tài khoản được phép và chỉ mở trong mạng tin cậy.", "Restrict allowed accounts and expose only to trusted networks."))
                : new AuditFinding(Severity.High, P("Remote Desktop bật nhưng không có NLA", "Remote Desktop enabled without NLA"),
                    P("Màn hình đăng nhập lộ trước khi xác thực — bề mặt cho BlueKeep và dò mật khẩu. Bật Network Level Authentication.",
                      "Login screen exposed pre-authentication — BlueKeep-class and brute-force surface. Enable Network Level Authentication.")));
        }

        // ================= Sources =================

        private static bool? FirewallEnabled(string profileKey)
        {
            foreach (var path in new[]
            {
                $@"SOFTWARE\Policies\Microsoft\WindowsFirewall\{profileKey}", // Group Policy wins
                $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profileKey}",
            })
            {
                int? v = RegInt(path, "EnableFirewall");
                if (v is not null) return v != 0;
            }
            return null;
        }

        private static int? RegInt(string path, string name)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(path);
                return k?.GetValue(name) is int v ? v : null;
            }
            catch { return null; }
        }

        private static bool RegKeyExists(string path)
        {
            try { using var k = Registry.LocalMachine.OpenSubKey(path); return k is not null; }
            catch { return false; }
        }

        /// <summary>COM INetworkListManager — same source as Settings → Network.</summary>
        private static List<(string, string)> ConnectedNetworks()
        {
            var list = new List<(string, string)>();
            try
            {
                Type? t = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"));
                if (t is null) return list;
                dynamic nlm = Activator.CreateInstance(t)!;
                foreach (dynamic net in nlm.GetNetworks(1 /* NLM_ENUM_NETWORK_CONNECTED */))
                {
                    int cat = net.GetCategory();
                    list.Add(((string)net.GetName(), cat switch { 0 => "Public", 1 => "Private", 2 => "Domain", _ => "?" }));
                }
            }
            catch (Exception ex) { Debug.WriteLine($"[NLM] {ex.Message}"); }
            return list;
        }

        /// <summary>Parses `netsh wlan show interfaces` by value (WPA2, CCMP…) so localized Windows works too.</summary>
        private static WifiInfo? WifiStatus()
        {
            try
            {
                var psi = new ProcessStartInfo("netsh", "wlan show interfaces")
                {
                    RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true,
                    StandardOutputEncoding = System.Text.Encoding.UTF8,
                };
                using var p = Process.Start(psi)!;
                string output = p.StandardOutput.ReadToEnd();
                p.WaitForExit(3000);
                if (output.Contains("location permission", StringComparison.OrdinalIgnoreCase) ||
                    output.Contains("ms-settings:privacy-location", StringComparison.OrdinalIgnoreCase))
                    return new WifiInfo("", LocationBlocked, "", "", "");

                var values = output.Split('\n')
                    .Select(l => l.Split(new[] { ':' }, 2))
                    .Where(kv => kv.Length == 2)
                    .Select(kv => (Key: kv[0].Trim(), Value: kv[1].Trim()))
                    .ToList();
                if (values.Count == 0) return null;

                string ssid = values.FirstOrDefault(v => v.Key == "SSID").Value ?? "";
                string auth = values.Select(v => v.Value).FirstOrDefault(v => Regex.IsMatch(v, @"^(WPA3|WPA2|WPA|Open|Shared|WEP|OWE)", RegexOptions.IgnoreCase)) ?? "";
                string cipher = values.Select(v => v.Value).FirstOrDefault(v => Regex.IsMatch(v, @"^(CCMP|GCMP|TKIP|WEP|None)", RegexOptions.IgnoreCase)) ?? "";
                string signal = values.Select(v => v.Value).FirstOrDefault(v => Regex.IsMatch(v, @"^\d{1,3}%$")) ?? "";
                string band = values.Select(v => v.Value).FirstOrDefault(v => Regex.IsMatch(v, @"^\d(\.\d)? GHz$")) ?? "";
                return auth.Length == 0 && ssid.Length == 0 ? null : new WifiInfo(ssid, auth, cipher, signal, band);
            }
            catch { return null; }
        }
    }
}
