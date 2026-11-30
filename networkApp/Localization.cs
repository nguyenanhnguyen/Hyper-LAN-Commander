using System;
using System.Collections.Generic;
using System.IO;
using System.Windows;

namespace networkApp
{
    /// <summary>
    /// Runtime EN/VI localization. All strings live here; XAML binds through DynamicResource and
    /// code calls T(key) or Pick(vi, en). The choice persists in %AppData%\HyperLAN\lang.cfg.
    /// </summary>
    public static class Localization
    {
        public const string VI = "vi";
        public const string EN = "en";
        public static string Current { get; private set; } = VI;

        private static readonly string ConfigPath = Path.Combine(AppProfile.RootDataDir, "lang.cfg");

        // key → (Vietnamese, English)
        private static readonly Dictionary<string, (string vi, string en)> Strings = new()
        {
            // ---- Settings & privacy ----
            ["L_Settings"] = ("Cài đặt", "Settings"),
            ["L_SetLanguage"] = ("NGÔN NGỮ", "LANGUAGE"),
            ["L_SetPrivacy"] = ("QUYỀN RIÊNG TƯ", "PRIVACY"),
            ["L_PrivacyMode"] = ("Ẩn thông tin nhạy cảm trên màn hình", "Hide sensitive details on screen"),
            ["L_PrivacyModeTip"] = ("Che địa chỉ và định danh trong cửa sổ, để ảnh chụp hay chia sẻ màn hình không làm lộ chúng. Bật/tắt nhanh bằng nút con mắt ở góc trên.",
                                    "Masks addresses and identifiers in the window so screenshots and screen sharing do not expose them. Toggle it quickly with the eye button at the top."),
            ["L_PrivacyStartup"] = ("Bật sẵn mỗi khi mở app", "Turn on when the app starts"),
            ["L_PrivacyWhat"] = ("THÔNG TIN ĐƯỢC CHE", "WHAT TO HIDE"),
            ["L_HideIp"] = ("Địa chỉ IP", "IP addresses"),
            ["L_HideIpTip"] = ("Mỗi địa chỉ (kèm port) hiện thành nhãn như IP-7C1E. Nhãn đổi mỗi lần mở app nên các ảnh chụp không thể ghép với nhau. Riêng 0.0.0.0 (mọi card mạng) giữ nguyên.",
                               "Each address, with its port, becomes a label such as IP-7C1E. Labels change every time the app starts, so screenshots cannot be linked. 0.0.0.0 (all interfaces) is shown as is."),
            ["L_HideMac"] = ("Địa chỉ MAC", "MAC addresses"),
            ["L_HideMacTip"] = ("Hiện thành nhãn như MAC-91AB, che cả mã nhà sản xuất.", "Shown as a label such as MAC-91AB, vendor part included."),
            ["L_HideId"] = ("Fingerprint, safety number và mã phiên", "Fingerprints, safety numbers and session IDs"),
            ["L_HideIdTip"] = ("Fingerprint hiện thành nhãn như ID-4F2A. Nút sao chép vẫn chép giá trị đầy đủ.",
                               "Fingerprints become a label such as ID-4F2A. The copy button still copies the full value."),
            ["L_HideNet"] = ("Tên Wi-Fi, tên mạng và hostname", "Wi-Fi, network and host names"),
            ["L_HideNetTip"] = ("Che toàn bộ, kể cả chữ đầu và độ dài. Tên Wi-Fi có thể cho biết vị trí của bạn.",
                                "Hidden completely, including the first letter and length. A Wi-Fi name can reveal where you are."),
            ["L_HideDev"] = ("Tên thiết bị (máy này và các peer)", "Device names (this PC and peers)"),
            ["L_HideDevTip"] = ("Tên máy Windows thường chứa tên người dùng.", "Windows computer names often contain the owner's name."),
            ["L_PrivacyReports"] = ("Áp dụng cho báo cáo HTML khi xuất", "Apply to exported HTML reports"),
            ["L_SetNotify"] = ("THÔNG BÁO", "NOTIFICATIONS"),
            ["L_FlashTaskbar"] = ("Nhấp nháy taskbar khi có tin nhắn hoặc file mới", "Flash the taskbar for new messages and file offers"),
            ["L_SettingsSaved"] = ("Thay đổi được lưu tự động.", "Changes are saved automatically."),
            ["L_Done"] = ("Xong", "Done"),
            ["L_PrivacyOnTip"] = ("Chế độ riêng tư đang bật — bấm để hiện thông tin", "Privacy mode is on — click to show details"),
            ["L_PrivacyOffTip"] = ("Ẩn thông tin nhạy cảm (chế độ riêng tư)", "Hide sensitive details (privacy mode)"),
            ["L_PrivacyOn"] = ("Đã bật chế độ riêng tư", "Privacy mode on"),
            ["L_PrivacyOff"] = ("Đã tắt chế độ riêng tư", "Privacy mode off"),

            // ---- Sidebar ----
            ["L_Tagline"] = ("Mạng LAN mã hóa đầu-cuối", "End-to-end encrypted LAN"),
            ["L_YourIdentity"] = ("DANH TÍNH CỦA BẠN", "YOUR IDENTITY"),
            ["L_CopyId"] = ("Sao chép fingerprint", "Copy fingerprint"),
            ["L_Copied"] = ("Đã sao chép fingerprint", "Fingerprint copied"),
            ["L_Devices"] = ("THIẾT BỊ", "DEVICES"),
            ["L_OnlineCount"] = ("{0} online", "{0} online"),
            ["L_Scan"] = ("Quét mạng", "Scan network"),
            ["L_Connect"] = ("Kết nối", "Connect"),
            ["L_ManualHint"] = ("IP hoặc IP:port", "IP or IP:port"),
            ["L_ManualTooltip"] = ("Kết nối thủ công khi discovery bị chặn (vd: mạng công ty, khác subnet).",
                                   "Connect manually when discovery is blocked (e.g. corporate network, different subnet)."),
            ["L_OpenDownloads"] = ("Mở thư mục nhận file", "Open received files folder"),
            ["L_InterfacesTip"] = ("Các card mạng đang phát discovery:", "Network interfaces used for discovery:"),
            ["L_FpTooltip"] = ("Dạng rút gọn của khóa danh tính máy này. Đọc cho bên kia để đối chiếu.",
                               "Short form of this machine's identity key. Read it aloud so the other side can compare."),
            ["L_StSecure"] = ("Phiên mã hóa", "Secure session"),
            ["L_StOnline"] = ("Online", "Online"),
            ["L_StOffline"] = ("Offline", "Offline"),
            ["L_BadgeNew"] = ("MỚI", "NEW"),
            ["L_BadgeVerified"] = ("✓ ĐÃ XÁC MINH", "✓ VERIFIED"),
            ["L_NoDevices"] = ("Chưa thấy thiết bị nào.\nMở Hyper-LAN trên máy khác cùng mạng — nó sẽ tự xuất hiện ở đây.",
                               "No devices yet.\nRun Hyper-LAN on another machine on this network — it will appear here automatically."),

            // ---- Chat ----
            ["L_ChatEmptyTitle"] = ("Chọn một thiết bị để bắt đầu", "Pick a device to get started"),
            ["L_ChatEmptyBody"] = ("Tin nhắn và file được mã hóa đầu-cuối bằng AES-256-GCM.\nKhóa phiên được dẫn xuất ở hai đầu từ trao đổi khóa tạm thời và không được gửi qua mạng.",
                                   "Messages and files are end-to-end encrypted with AES-256-GCM.\nSession keys are derived on both ends from an ephemeral key exchange and are never sent over the network."),
            ["L_Feat1"] = ("🔍  Tự phát hiện máy trong LAN (broadcast + multicast trên mọi card mạng)",
                           "🔍  Zero-config discovery (broadcast + multicast on every interface)"),
            ["L_Feat2"] = ("🔐  Hybrid hậu lượng tử ECDHE + ML-KEM-768, AES-256-GCM, khóa danh tính trong TPM",
                           "🔐  Post-quantum hybrid ECDHE + ML-KEM-768, AES-256-GCM, TPM-backed identity"),
            ["L_Feat3"] = ("⏯  Truyền file tự resume khi rớt mạng, kiểm SHA-256 đầu-cuối",
                           "⏯  File transfers auto-resume after drops, end-to-end SHA-256 check"),
            ["L_Feat4"] = ("🖱  Kéo-thả file vào đây (hoặc Ctrl+V) để gửi", "🖱  Drag & drop (or Ctrl+V) files here to send"),
            ["L_InputHint"] = ("Nhập tin nhắn… (Enter để gửi, Shift+Enter xuống dòng)",
                               "Type a message… (Enter to send, Shift+Enter for a new line)"),
            ["L_Send"] = ("Gửi", "Send"),
            ["L_FileTooltip"] = ("Gửi file (bên kia sẽ được hỏi trước khi nhận)",
                                 "Send files (the receiver is asked before accepting)"),
            ["L_DropHere"] = ("Thả để gửi file", "Drop to send"),
            ["L_SecureSub"] = ("🔒 Mã hóa đầu-cuối · {1} · AES-256-GCM · PFS · phiên {0}",
                               "🔒 End-to-end encrypted · {1} · AES-256-GCM · PFS · session {0}"),
            ["L_OnlineSub"] = ("Online — phiên mã hóa sẽ được thiết lập khi bạn gửi",
                               "Online — an encrypted session is set up when you send"),
            ["L_OfflineSub"] = ("Offline — tin nhắn sẽ được gửi khi kết nối lại được",
                                "Offline — will try to reach it when you send"),
            ["L_SafetyBtn"] = ("Safety number", "Safety number"),
            ["L_SafetyTitle"] = ("Xác minh danh tính (phát hiện kẻ đứng giữa)", "Verify identity (detects a man-in-the-middle)"),
            ["L_SafetyBody"] = ("So dãy số này với màn hình của bên kia (gặp mặt hoặc gọi điện). Nếu hai bên giống hệt nhau thì không có ai chen giữa.",
                                "Compare these digits with the other screen (in person or by phone). If both match, nobody is in the middle."),
            ["L_SafetyNone"] = ("Cần kết nối với peer ít nhất một lần để có safety number.",
                                "Connect to this peer at least once to get a safety number."),
            ["L_MarkVerified"] = ("Đánh dấu đã xác minh", "Mark as verified"),
            ["L_Unverify"] = ("Bỏ xác minh", "Remove verification"),
            ["L_You"] = ("Bạn", "You"),

            // ---- Status ----
            ["L_StatusReady"] = ("Sẵn sàng", "Ready"),
            ["L_Scanning"] = ("Đang quét mạng…", "Scanning…"),
            ["L_ScanDone"] = ("Quét xong: {0} thiết bị online", "Scan complete: {0} device(s) online"),
            ["L_ScanNone"] = ("Không thấy thiết bị nào — kiểm tra firewall (cho phép mạng Private) hoặc AP isolation của Wi-Fi",
                              "No devices found — check the firewall (allow Private networks) or Wi-Fi client isolation"),
            ["L_ScanError"] = ("Lỗi quét: {0}", "Scan error: {0}"),
            ["L_Seen"] = ("Phát hiện: {0}", "Discovered: {0}"),
            ["L_PeerLeft"] = ("{0} đã rời mạng", "{0} left the network"),
            ["L_Connecting"] = ("Đang kết nối {0}…", "Connecting to {0}…"),
            ["L_Verified"] = ("🔒 Phiên mã hóa với {0} ({1})", "🔒 Secure session with {0} ({1})"),
            ["L_SessionLost"] = ("Mất phiên với {0}", "Session with {0} closed"),
            ["L_ConnectFail"] = ("Kết nối thất bại: {0}", "Connection failed: {0}"),
            ["L_SelfConnect"] = ("Đó là chính máy này", "That's this machine"),
            ["L_SelectFirst"] = ("Hãy chọn một thiết bị trước", "Select a device first"),
            ["L_SendFail"] = ("Gửi thất bại: {0}", "Send failed: {0}"),
            ["L_Unknown"] = ("(chưa rõ tên)", "(unknown)"),
            ["L_NetChanged"] = ("Mạng thay đổi — đã dò lại card mạng và thông báo lại", "Network changed — interfaces re-scanned and re-announced"),
            ["L_Rejected"] = ("Từ chối kết nối từ {0}: {1}", "Rejected connection from {0}: {1}"),
            ["L_TamperedChat"] = ("⚠ Kết nối bị đóng: một gói tin không qua được kiểm tra toàn vẹn AES-GCM (có thể bị sửa đổi trên đường truyền).",
                                  "⚠ Connection closed: a packet failed AES-GCM integrity check (possibly modified in transit)."),
            ["L_IncomingFile"] = ("{0} muốn gửi file {1}", "{0} wants to send {1}"),
            ["L_SkipFolder"] = ("Bỏ qua thư mục {0} (chỉ gửi được file)", "Skipped folder {0} (only files can be sent)"),
            ["L_ChooseFile"] = ("Chọn file để gửi", "Choose files to send"),
            ["L_Fatal"] = ("Lỗi không mong muốn", "Unexpected error"),

            // ---- Transfers ----
            ["L_Accept"] = ("Nhận", "Accept"),
            ["L_Decline"] = ("Từ chối", "Decline"),
            ["L_Cancel"] = ("Hủy", "Cancel"),
            ["L_ShowFile"] = ("Mở thư mục", "Show in folder"),
            ["L_TrTo"] = ("gửi tới {0}", "to {0}"),
            ["L_TrFrom"] = ("từ {0}", "from {0}"),
            ["L_TrOffering"] = ("Đang chờ {0} đồng ý…", "Waiting for {0} to accept…"),
            ["L_TrAsk"] = ("Muốn gửi file này cho bạn", "Wants to send you this file"),
            ["L_OfferResume"] = (" — đã có {0}%, sẽ tải tiếp", " — {0}% already here, will resume"),
            ["L_TrPreparing"] = ("Đang kiểm tra phần đã nhận trước đó…", "Checking previously received data…"),
            ["L_ProgSend"] = ("Đang gửi", "Sending"),
            ["L_ProgRecv"] = ("Đang nhận", "Receiving"),
            ["L_TrResumedFrom"] = (" · tiếp tục từ {0}%", " · resumed from {0}%"),
            ["L_TrReconnecting"] = ("Mất kết nối — đang tự kết nối lại để tải tiếp (lần {0})…",
                                    "Connection lost — reconnecting to resume (attempt {0})…"),
            ["L_TrPaused"] = ("Tạm dừng — mất kết nối, sẽ tự tiếp tục khi bên gửi quay lại",
                              "Paused — connection lost, resumes automatically when the sender is back"),
            ["L_TrVerifying"] = ("Đang đối chiếu SHA-256…", "Verifying SHA-256…"),
            ["L_TrDelivered"] = ("✓ Đã giao — bên nhận xác nhận SHA-256 khớp", "✓ Delivered — receiver confirmed SHA-256"),
            ["L_TrReceived"] = ("✓ Đã nhận — SHA-256 khớp", "✓ Received — SHA-256 verified"),
            ["L_TrRejected"] = ("Đã bị từ chối", "Declined"),
            ["L_TrCanceled"] = ("Đã hủy (phần dở dang được giữ để tải tiếp)", "Canceled (partial data kept for resume)"),
            ["L_TrCanceledPeer"] = ("Bên kia đã hủy", "Canceled by the other side"),
            ["L_TrEta"] = ("còn {0}", "{0} left"),
            ["L_ErrTimeout"] = ("Bên nhận không phản hồi", "No response from receiver"),
            ["L_ErrIntegrity"] = ("✗ SHA-256 không khớp — dữ liệu hỏng đã bị loại bỏ", "✗ SHA-256 mismatch — corrupted data discarded"),
            ["L_ErrDiskFull"] = ("Ổ đĩa bên nhận không đủ chỗ", "Receiver's disk is full"),
            ["L_ErrPeerGone"] = ("Mất kết nối quá lâu — gửi lại để tải tiếp từ chỗ dừng", "Peer unreachable too long — resend to resume where it stopped"),
            ["L_ErrBusy"] = ("File này đang được nhận ở một transfer khác", "This file is already being received"),
            ["L_ErrIo"] = ("Lỗi: {0}", "Error: {0}"),
            ["L_SentStatus"] = ("Đã giao {0}", "Delivered {0}"),
            ["L_RecvStatus"] = ("Đã nhận {0}", "Received {0}"),

            // ---- Navigation ----
            ["N_Chat"] = ("Trò chuyện", "Chat"),
            ["N_Security"] = ("An ninh", "Security"),

            // ---- Security Center ----
            ["S_Title"] = ("Trung tâm An ninh Mạng", "Network Security Center"),
            ["S_Subtitle"] = ("Kiểm định LAN · giám sát tấn công · soi giao thức · Attack Lab",
                              "LAN audit · threat monitoring · protocol inspection · Attack Lab"),
            ["S_Export"] = ("Xuất báo cáo HTML", "Export HTML report"),
            ["S_TabOverview"] = ("Tổng quan", "Overview"),
            ["S_TabLan"] = ("Kiểm định LAN", "LAN Audit"),
            ["S_TabDevice"] = ("Máy này", "This Device"),
            ["S_TabInspector"] = ("Soi giao thức", "Protocol Inspector"),
            ["S_TabLab"] = ("Attack Lab", "Attack Lab"),
            ["S_TabTools"] = ("Công cụ", "Tools"),

            ["S_CardDevice"] = ("ĐIỂM MÁY NÀY", "DEVICE SCORE"),
            ["S_CardLan"] = ("THIẾT BỊ LAN", "LAN DEVICES"),
            ["S_CardMonitor"] = ("GIÁM SÁT ARP", "ARP MONITOR"),
            ["S_CardLab"] = ("ATTACK LAB", "ATTACK LAB"),
            ["S_CardProtocol"] = ("GIAO THỨC HLC3", "HLC3 PROTOCOL"),
            ["S_Events"] = ("Nhật ký sự kiện an ninh", "Security event log"),
            ["S_NoEvents"] = ("Chưa có sự kiện nào. Giám sát ARP chạy nền mỗi 4 giây.", "No events yet. The ARP monitor runs every 4 seconds."),
            ["S_NotRun"] = ("chưa chạy", "not run"),

            ["S_LanIntro"] = ("Quét không xâm nhập: ping sweep → bảng ARP → TCP connect scan các cổng hay bị khai thác → banner, chứng chỉ TLS, Redis không mật khẩu… Chỉ dải private, không thử mật khẩu.",
                              "Non-intrusive: ping sweep → ARP table → TCP connect scan of commonly abused ports → banners, TLS certificates, unauthenticated Redis… Private ranges only, no password guessing."),
            ["S_Interface"] = ("Card mạng", "Interface"),
            ["S_WholeSubnet"] = ("Cả subnet (tối đa /22)", "Whole subnet (max /22)"),
            ["S_Consent"] = ("Tôi sở hữu hoặc được phép kiểm định mạng này", "I own or am authorized to audit this network"),
            ["S_StartScan"] = ("Bắt đầu quét", "Start scan"),
            ["S_Stop"] = ("Dừng", "Stop"),
            ["S_NeedConsent"] = ("Hãy xác nhận bạn có quyền kiểm định mạng này.", "Please confirm you are authorized to audit this network."),

            ["S_DeviceIntro"] = ("Bề mặt tấn công của chính máy này: cổng đang lắng nghe + tiến trình, firewall, loại mạng, bảo mật Wi-Fi.",
                                 "This machine's attack surface: listening ports + processes, firewall, network profile, Wi-Fi security."),
            ["S_RunAudit"] = ("Kiểm tra lại", "Re-run audit"),
            ["S_Listeners"] = ("Cổng đang lắng nghe", "Listening sockets"),
            ["S_OnlyExposed"] = ("Chỉ hiện cổng lộ ra mạng", "Exposed only"),

            ["S_InspIntro"] = ("Mọi record HLC3 vào/ra máy này theo thời gian thực. Bật \"Góc nhìn kẻ nghe lén\" để chỉ hiện những gì thấy được trên đường truyền.",
                               "Every HLC3 record entering/leaving this machine, live. Toggle \"Eavesdropper view\" to show only what is visible on the wire."),
            ["S_Capture"] = ("Ghi", "Capture"),
            ["S_Eavesdrop"] = ("Góc nhìn kẻ nghe lén", "Eavesdropper view"),
            ["S_Clear"] = ("Xóa", "Clear"),
            ["S_InspHint"] = ("Gửi một tin nhắn hoặc file cho peer để thấy bắt tay hybrid ECDHE + ML-KEM, chữ ký ECDSA và các record AES-GCM.",
                              "Send a message or file to a peer to watch the hybrid ECDHE + ML-KEM handshake, ECDSA signature and AES-GCM records."),

            ["S_LabIntro"] = ("Tự tấn công chính giao thức của app bằng proxy MITM trên giao diện loopback — 19 kịch bản, mỗi kịch bản có bằng chứng đo được (kèm nhóm đối chứng khi cần). Chạy cô lập, không ảnh hưởng phiên thật.",
                              "Attack the app's own protocol through a MITM proxy on the loopback interface — 19 scenarios, each with measured evidence (with control runs where meaningful). Real sessions are not affected."),

            ["S_Posture"] = ("CẤU HÌNH MẬT MÃ", "CRYPTOGRAPHIC POSTURE"),
            ["S_Policies"] = ("CHÍNH SÁCH", "POLICIES"),
            ["S_Lockdown"] = ("Lockdown (zero-trust)", "Lockdown (zero trust)"),
            ["S_LockdownTip"] = ("Chỉ nhận kết nối từ danh tính đã xác minh safety number.", "Accept only identities verified by safety number."),
            ["S_RequirePq"] = ("Bắt buộc hậu lượng tử", "Require post-quantum"),
            ["S_RequirePqTip"] = ("Từ chối phiên không có ML-KEM (chống thu-trước-giải-mã-sau).", "Refuse sessions without ML-KEM (harvest-now-decrypt-later)."),
            ["S_Canary"] = ("Cổng mồi (canary)", "Canary ports"),
            ["S_CanaryTip"] = ("Mở cổng giả 21/23/3306/5900/6379… — ai chạm vào là báo động.", "Decoy 21/23/3306/5900/6379… — any touch raises an alert."),
            ["S_RunLab"] = ("Chạy toàn bộ tấn công", "Run all attacks"),
            ["S_Defense"] = ("Phòng thủ", "Defense"),
            ["S_Evidence"] = ("Bằng chứng", "Evidence"),

            ["S_ToolsIntro"] = ("Chẩn đoán mạng: ICMP ping, traceroute (TTL tăng dần), DNS; đo đường truyền mã hóa tới peer (RTT, jitter, thông lượng).",
                                "Diagnostics: ICMP ping, traceroute (incrementing TTL), DNS; encrypted link test to a peer (RTT, jitter, throughput)."),
            ["S_Target"] = ("Đích (IP / tên miền)", "Target (IP / hostname)"),
            ["S_LinkTest"] = ("Đo đường truyền mã hóa tới peer", "Encrypted link test to peer"),
            ["S_Run"] = ("Chạy", "Run"),
            ["S_NoPeers"] = ("(chưa có phiên nào đang mở)", "(no active sessions)"),

            // ---- Identity warnings ----
            ["L_KeyChangedChat"] = ("⚠ Cảnh báo: tên máy \"{0}\" trước đây thuộc danh tính {1}, nay là {2}.",
                                    "⚠ Warning: the name \"{0}\" belonged to identity {1}; it now presents {2}."),
            ["L_KeyChangedTitle"] = ("Cảnh báo an ninh", "Security warning"),
            ["L_KeyChangedBody"] = ("Danh tính mật mã của \"{0}\" đã thay đổi.\n\nTrước: {1}{3}\nNay:   {2}\n\n" +
                                    "Có thể máy đó đã cài lại app, hoặc một máy khác đang mạo danh.\n" +
                                    "Hãy so safety number với người bên kia trước khi gửi thông tin nhạy cảm.",
                                    "The cryptographic identity of \"{0}\" has changed.\n\nWas: {1}{3}\nNow: {2}\n\n" +
                                    "The app may have been reinstalled on that machine, or another machine is impersonating it.\n" +
                                    "Compare safety numbers with the other person before sending anything sensitive."),
            ["L_WasVerified"] = ("  (đã được xác minh trước đó)", "  (previously verified)"),
            ["L_NewIdentity"] = ("Lần đầu gặp danh tính này — hãy so safety number nếu cần chắc chắn",
                                 "First time seeing this identity — compare safety numbers to be sure"),
        };

        /// <summary>Call once, before InitializeComponent.</summary>
        public static void Initialize()
        {
            string code = VI;
            try
            {
                if (File.Exists(ConfigPath))
                {
                    string saved = File.ReadAllText(ConfigPath).Trim();
                    if (saved is VI or EN) code = saved;
                }
            }
            catch { }
            Apply(code, persist: false);
        }

        public static void Toggle() => Apply(Current == VI ? EN : VI);

        public static void Apply(string code, bool persist = true)
        {
            Current = code;
            foreach (var (key, (vi, en)) in Strings)
                Application.Current.Resources[key] = code == EN ? en : vi;

            if (!persist) return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
                File.WriteAllText(ConfigPath, code);
            }
            catch { }
        }

        /// <summary>Runtime-generated text (scan results, alerts) in the current language.</summary>
        public static string Pick(string vi, string en) => Current == EN ? en : vi;

        /// <summary>Static string lookup for code-behind.</summary>
        public static string T(string key)
            => Application.Current?.Resources[key] as string ?? key;
    }
}
