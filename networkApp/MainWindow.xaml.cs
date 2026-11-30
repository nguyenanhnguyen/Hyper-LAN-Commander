using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using networkApp.Security;

namespace networkApp
{
    /// <summary>
    /// Thin orchestration layer: services raise events on background threads; the UI marshals with
    /// BeginInvoke, so a network thread never waits on the UI.
    /// </summary>
    public partial class MainWindow : Window
    {
        private readonly AppProfile _profile;
        private readonly CryptoService _crypto;
        private readonly TrustStore _trust;
        private readonly SecurityPolicy _policy;
        private readonly MessagingService _messaging;
        private readonly FileTransferService _files;
        private readonly DiscoveryService _discovery;
        private readonly SecurityLog _secLog = new();
        private readonly ThreatMonitor _monitor;
        private readonly CanaryService _canary;
        private readonly LinkTestService _linkTest;

        private readonly ObservableCollection<PeerViewModel> _peers = new();
        private readonly Dictionary<string, PeerViewModel> _peerByFp = new();
        private readonly Dictionary<string, ObservableCollection<ChatItem>> _history = new();
        private readonly Dictionary<Guid, TransferViewModel> _transfers = new();
        private PeerViewModel? _active;

        private readonly DispatcherTimer _statsTimer;
        private long _lastSent, _lastRecv;
        private DateTime _lastStatsAt = DateTime.UtcNow;

        public MainWindow()
        {
            AppSettings.Load();
            Privacy.Initialize();
            Localization.Initialize();
            InitializeComponent();

            _profile = AppProfile.Acquire();
            Privacy.RegisterDeviceName(_profile.DisplayName);
            Privacy.RegisterDeviceName(Environment.MachineName);
            Privacy.RegisterDeviceName(Environment.UserName);
            _crypto = new CryptoService(_profile.DataDir, preferHardware: true);
            _trust = new TrustStore(_profile.DataDir);
            _policy = SecurityPolicy.Load(_profile.DataDir);

            _messaging = new MessagingService(_crypto, _profile.DisplayName, _profile.PreferredTcpPort);
            _files = new FileTransferService(_messaging, _profile.DownloadDir);
            _linkTest = new LinkTestService(_messaging);
            ApplyPolicy();
            WireMessaging();
            WireFiles();
            _messaging.Start();

            _discovery = new DiscoveryService(_messaging.InstanceId, _crypto, _profile.DisplayName, _messaging.ListenPort);
            WireDiscovery();
            _discovery.Start();

            _monitor = new ThreatMonitor(_secLog);
            _monitor.Start();
            _canary = new CanaryService(_secLog);
            if (_policy.CanaryPorts) _canary.Start();

            securityView.Initialize(new SecurityContext
            {
                Messaging = _messaging,
                Discovery = _discovery,
                Crypto = _crypto,
                Log = _secLog,
                Monitor = _monitor,
                Canary = _canary,
                LinkTest = _linkTest,
                Policy = _policy,
                ApplyPolicy = ApplyPolicy,
                MachineName = _profile.DisplayName,
                ReportFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "HyperLAN Reports"),
                ConnectedPeers = () => _peers.Where(p => p.IsConnected)
                                             .Select(p => new PeerOption { Fingerprint = p.Fingerprint, Name = p.Name }).ToList(),
            });
            securityView.UnseenAlertsChanged += n =>
            {
                badgeAlerts.Visibility = n > 0 ? Visibility.Visible : Visibility.Collapsed;
                txtAlerts.Text = n > 9 ? "9+" : n.ToString();
            };

            var view = (ListCollectionView)CollectionViewSource.GetDefaultView(_peers);
            view.SortDescriptions.Add(new SortDescription(nameof(PeerViewModel.SortKey), ListSortDirection.Ascending));
            view.IsLiveSorting = true;
            view.LiveSortingProperties.Add(nameof(PeerViewModel.SortKey));
            lstPeers.ItemsSource = view;

            LoadKnownPeers();
            UpdateIdentityCard();
            UpdatePeerCount();
            if (!_profile.IsDefault) Title += $"  —  profile #{_profile.Name}";

            _statsTimer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => UpdateNetStats(), Dispatcher);
            _statsTimer.Start();
            UpdateNetStats();

            settingsView.LanguageChanged += OnLanguageChanged;
            settingsView.Closed += () => (lstPeers.SelectedItem is null ? (IInputElement)btnSettings : txtInput).Focus();
            Privacy.Changed += () => Ui(OnPrivacyChanged);
            UpdatePrivacyButton();
        }

        private void Ui(Action a) => Dispatcher.BeginInvoke(a);

        /// <summary>Pushes the persisted policy into the running services.</summary>
        private void ApplyPolicy()
        {
            _messaging.RequirePostQuantum = _policy.RequirePostQuantum;
            _messaging.IdentityFilter = _policy.Lockdown ? fp => _trust.Get(fp)?.Verified == true : null;
            if (_canary is null) return; // first call happens before the canary exists
            if (_policy.CanaryPorts && _canary.ActivePorts.Count == 0) _canary.Start();
            else if (!_policy.CanaryPorts) _canary.Stop();
        }

        // =====================================================================
        //  Service events
        // =====================================================================

        private void WireDiscovery()
        {
            _discovery.PeerSeen += p =>
            {
                _messaging.AddEndpoint(p.Fingerprint, p.TcpEndPoint);
                Ui(() =>
                {
                    bool wasOnline = _peerByFp.TryGetValue(p.Fingerprint, out var existing) && existing.IsOnline;
                    var vm = GetPeer(p.Fingerprint, p.Name);
                    if (!vm.IsConnected) vm.Name = p.Name;
                    vm.Endpoint = p.TcpEndPoint.ToString();
                    vm.IsDiscovered = true;
                    if (!wasOnline) SetStatus(Fmt.F("L_Seen", p.Name));
                    UpdatePeerCount();
                    if (vm == _active) RefreshHeader();
                });
            };

            _discovery.PeerLost += p => Ui(() =>
            {
                if (!_peerByFp.TryGetValue(p.Fingerprint, out var vm)) return;
                vm.IsDiscovered = false;
                if (!vm.IsConnected) SetStatus(Fmt.F("L_PeerLeft", vm.Name));
                UpdatePeerCount();
                if (vm == _active) RefreshHeader();
            });

            _discovery.NetworkChanged += () => Ui(() =>
            {
                UpdateIdentityCard();
                SetStatus(Localization.T("L_NetChanged"));
            });

            _discovery.SpoofRejected += (from, why) => _secLog.Add(Severity.High, SecurityCategory.Network,
                Localization.Pick($"Gói discovery giả mạo từ {from.Address}", $"Forged discovery packet from {from.Address}"),
                Localization.Pick($"{why}. Có thể ai đó đang cố hút kết nối về máy mình (rogue peer).",
                                  $"{why}. Someone may be trying to attract connections to their host (rogue peer)."),
                dedupeKey: $"disc-spoof:{from.Address}:{why}");
        }

        private void WireMessaging()
        {
            _messaging.SessionEstablished += info => Ui(() => OnSessionEstablished(info));

            _messaging.SessionLost += (fp, reason) => Ui(() =>
            {
                if (!_peerByFp.TryGetValue(fp, out var vm)) return;
                vm.IsConnected = false;
                if (reason == CloseReason.Tampered)
                {
                    AddChat(fp, new ChatItem { Kind = ChatKind.Warning, Text = Localization.T("L_TamperedChat") });
                    _secLog.Add(Severity.High, SecurityCategory.Protocol,
                        Localization.Pick($"Phiên với {vm.Name} bị cắt: gói bị sửa trên đường truyền", $"Session with {vm.Name} terminated: record modified in transit"),
                        Localization.Pick("Record không qua kiểm tra AES-GCM (tag sai / nonce lệch) — dấu hiệu MITM chủ động.",
                                          "A record failed AES-GCM verification (bad tag / nonce gap) — sign of an active MITM."));
                }
                if (reason != CloseReason.Shutdown) SetStatus(Fmt.F("L_SessionLost", vm.Name));
                UpdatePeerCount();
                if (vm == _active) RefreshHeader();
            });

            _messaging.RttUpdated += (fp, ms) => Ui(() =>
            {
                if (!_peerByFp.TryGetValue(fp, out var vm)) return;
                vm.RttMs = ms;
                if (vm == _active) RefreshRtt();
            });

            _messaging.TextReceived += (fp, text) => Ui(() =>
            {
                var vm = GetPeer(fp, Localization.T("L_Unknown"));
                AddChat(fp, new ChatItem { Kind = ChatKind.Theirs, Text = text });
                if (vm != _active) vm.Unread++;
                FlashIfInactive();
            });

            _messaging.ConnectionRejected += (endpoint, reason, detail) => Ui(() =>
            {
                if (reason == CloseReason.SelfConnection) return;
                string why = reason switch
                {
                    CloseReason.Tampered => "AES-GCM tag mismatch",
                    CloseReason.AuthFailed => "handshake authentication failed",
                    CloseReason.ProtocolError => "protocol violation",
                    CloseReason.IdentityMismatch => "identity mismatch",
                    CloseReason.Timeout => "handshake timeout",
                    CloseReason.Policy => "security policy",
                    _ => reason.ToString(),
                };
                if (reason != CloseReason.Timeout) SetStatus(Fmt.F("L_Rejected", endpoint, why));

                var (sev, title) = reason switch
                {
                    CloseReason.IdentityMismatch => (Severity.High, Localization.Pick("Địa chỉ của peer trả lời bằng một danh tính khác: nghi mạo danh", "Peer address answered with a different identity: possible impersonation")),
                    CloseReason.AuthFailed => (Severity.High, Localization.Pick("Bắt tay thất bại xác thực — nghi MITM", "Handshake authentication failed — possible MITM")),
                    CloseReason.Tampered => (Severity.High, Localization.Pick("Gói bị sửa trong lúc bắt tay", "Record modified during handshake")),
                    CloseReason.Policy => (Severity.Medium, Localization.Pick("Kết nối bị chặn bởi chính sách bảo mật", "Connection blocked by security policy")),
                    CloseReason.ProtocolError => (Severity.Medium, Localization.Pick("Vi phạm giao thức (rác / fuzzing / client lạ)", "Protocol violation (garbage / fuzzing / foreign client)")),
                    _ => (Severity.Low, Localization.Pick("Kết nối không hoàn tất bắt tay (port scan / slowloris?)", "Connection never completed the handshake (port scan / slowloris?)")),
                };
                _secLog.Add(sev, SecurityCategory.Protocol, title, $"{endpoint} · {why} · {detail}",
                            dedupeKey: reason == CloseReason.Timeout ? $"hs-timeout:{endpoint.Split(':')[0]}" : null);
            });
        }

        private void OnSessionEstablished(PeerSessionInfo info)
        {
            var vm = GetPeer(info.Fingerprint, info.Name);
            vm.Name = info.Name;
            vm.IsConnected = true;
            vm.PublicKey = info.PublicKey;
            vm.SessionId = info.SessionId;
            vm.Suite = info.Suite;
            if (!vm.IsDiscovered || string.IsNullOrEmpty(vm.Endpoint))
                vm.Endpoint = info.ListenEndPoint.ToString();

            // TOFU: record the authenticated identity; warn when a known name presents a new key.
            var obs = _trust.Observe(info.Fingerprint, info.Name, info.PublicKey, info.RemoteEndPoint.Address.ToString(), info.ListenPort);
            vm.IsVerified = obs.Peer.Verified;
            vm.IsNew = obs.IsNew;
            vm.LastSeen = DateTime.Now;

            if (obs.Conflict is { } old)
            {
                AddChat(info.Fingerprint, new ChatItem { Kind = ChatKind.Warning, Text = Fmt.F("L_KeyChangedChat", info.Name, old.Fingerprint, info.Fingerprint) });
                if (_peerByFp.TryGetValue(old.Fingerprint, out var oldVm) && !oldVm.IsOnline) RemovePeer(oldVm);
                _secLog.Add(old.Verified ? Severity.Critical : Severity.High, SecurityCategory.Identity,
                    Localization.Pick($"Danh tính của \"{info.Name}\" đã thay đổi", $"Identity of \"{info.Name}\" changed"),
                    $"{old.Fingerprint} → {info.Fingerprint} · {info.RemoteEndPoint}");
                MessageBox.Show(this,
                    Privacy.Mask(Fmt.F("L_KeyChangedBody", info.Name, old.Fingerprint, info.Fingerprint, old.Verified ? Localization.T("L_WasVerified") : "")),
                    Localization.T("L_KeyChangedTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else if (obs.IsNew)
            {
                AddChat(info.Fingerprint, new ChatItem { Kind = ChatKind.System, Text = Localization.T("L_NewIdentity") });
            }

            SetStatus(Fmt.F("L_Verified", info.Name, info.Fingerprint));
            UpdatePeerCount();
            if (vm == _active) RefreshHeader();
        }

        private void WireFiles()
        {
            _files.Updated += snap => Ui(() =>
            {
                if (!_transfers.TryGetValue(snap.Id, out var vm))
                {
                    var peer = GetPeer(snap.PeerFingerprint, Localization.T("L_Unknown"));
                    vm = new TransferViewModel(snap, peer.Name);
                    _transfers[snap.Id] = vm;
                    AddChat(snap.PeerFingerprint, new ChatItem { Kind = ChatKind.Transfer, Transfer = vm });
                    if (snap.State == TransferState.AwaitingDecision)
                    {
                        SetStatus(Fmt.F("L_IncomingFile", peer.Name, snap.FileName));
                        if (peer != _active) peer.Unread++;
                        FlashIfInactive();
                    }
                }
                else vm.Apply(snap);

                if (snap.State == TransferState.Completed)
                    SetStatus(Fmt.F(snap.Direction == TransferDirection.Send ? "L_SentStatus" : "L_RecvStatus", snap.FileName));
                if (snap.State == TransferState.Failed && snap.Error == TransferError.Integrity)
                    _secLog.Add(Severity.High, SecurityCategory.Protocol,
                        Localization.Pick($"File \"{snap.FileName}\" sai SHA-256 — đã loại bỏ", $"File \"{snap.FileName}\" failed SHA-256 — discarded"),
                        Localization.Pick("Dữ liệu nhận không khớp hash của người gửi.", "Received data does not match the sender's hash."),
                        dedupeKey: "sha:" + snap.Id);
            });
        }

        // =====================================================================
        //  Peers & history
        // =====================================================================

        private PeerViewModel GetPeer(string fp, string name)
        {
            if (_peerByFp.TryGetValue(fp, out var vm)) return vm;
            vm = new PeerViewModel(fp, name);
            _peerByFp[fp] = vm;
            _peers.Add(vm);
            txtNoPeers.Visibility = Visibility.Collapsed;
            return vm;
        }

        private void RemovePeer(PeerViewModel vm)
        {
            if (vm == _active) return;
            _peers.Remove(vm);
            _peerByFp.Remove(vm.Fingerprint);
            txtNoPeers.Visibility = _peers.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        /// <summary>Known peers (last 30 days) appear offline; sending dials their last address.</summary>
        private void LoadKnownPeers()
        {
            foreach (var k in _trust.Recent(TimeSpan.FromDays(30)))
            {
                var vm = GetPeer(k.Fingerprint, k.Name);
                vm.IsVerified = k.Verified;
                vm.PublicKey = k.PublicKey;
                vm.LastSeen = k.LastSeen;
                if (k.LastAddress is not null && IPAddress.TryParse(k.LastAddress, out var ip) && k.LastPort > 0)
                {
                    var ep = new IPEndPoint(ip, k.LastPort);
                    vm.Endpoint = ep.ToString();
                    _messaging.AddEndpoint(k.Fingerprint, ep);
                }
            }
        }

        private ObservableCollection<ChatItem> History(string fp)
        {
            if (!_history.TryGetValue(fp, out var h)) _history[fp] = h = new ObservableCollection<ChatItem>();
            return h;
        }

        private void AddChat(string fp, ChatItem item)
        {
            var h = History(fp);
            h.Add(item);
            if (h.Count > 2000) h.RemoveAt(0); // bounded memory
            if (_active?.Fingerprint == fp) ScrollToEnd();
        }

        private void ScrollToEnd()
        {
            if (lstMessages.Items.Count == 0) return;
            Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
            {
                if (lstMessages.Items.Count > 0) lstMessages.ScrollIntoView(lstMessages.Items[^1]);
            });
        }

        // =====================================================================
        //  Selection & header
        // =====================================================================

        private void lstPeers_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (lstPeers.SelectedItem is PeerViewModel vm) SelectPeer(vm);
        }

        private void SelectPeer(PeerViewModel vm)
        {
            _active = vm;
            vm.Unread = 0;
            if (!Equals(lstPeers.SelectedItem, vm)) lstPeers.SelectedItem = vm;
            lstMessages.ItemsSource = History(vm.Fingerprint);
            pnlEmpty.Visibility = Visibility.Collapsed;
            pnlHeader.Visibility = Visibility.Visible;
            pnlInput.IsEnabled = true;
            pnlSafety.Visibility = Visibility.Collapsed;
            ShowSecurity(false);
            RefreshHeader();
            ScrollToEnd();
            txtInput.Focus();
        }

        private void RefreshHeader()
        {
            if (_active is not { } p) return;
            txtChatTitle.Text = Privacy.Name(p.Name);
            txtAvatar.Text = p.Initials;
            string id = Privacy.Mask(p.Fingerprint);
            txtPeerFp.Text = (id == p.Fingerprint ? $"ID {id}" : id) // an alias already reads "ID-xxxx"
                           + (string.IsNullOrEmpty(p.Endpoint) ? "" : $"  ·  {Privacy.Mask(p.Endpoint)}");
            txtChatSub.Text = p.IsConnected
                ? Fmt.F("L_SecureSub", Privacy.SessionId(p.SessionId ?? "-"), p.Suite == Handshake.SuiteHybrid ? "ECDHE + ML-KEM-768 (post-quantum)" : "ECDHE-P256")
                : Localization.T(p.IsDiscovered ? "L_OnlineSub" : "L_OfflineSub");
            txtChatSub.Foreground = (System.Windows.Media.Brush)FindResource(p.IsConnected ? "SuccessText" : "Muted");
            badgeVerified.Visibility = p.IsVerified ? Visibility.Visible : Visibility.Collapsed;
            RefreshRtt();
            if (pnlSafety.Visibility == Visibility.Visible) RefreshSafety();
        }

        private void RefreshRtt()
        {
            if (_active is not { } p) return;
            badgeRtt.Visibility = p.HasRtt ? Visibility.Visible : Visibility.Collapsed;
            txtRtt.Text = $"RTT {p.RttText}";
        }

        private void btnSafety_Click(object sender, RoutedEventArgs e)
        {
            pnlSafety.Visibility = pnlSafety.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
            if (pnlSafety.Visibility == Visibility.Visible) RefreshSafety();
        }

        private void RefreshSafety()
        {
            if (_active is not { } p) return;
            if (p.PublicKey is null)
            {
                txtSafety.Text = Localization.T("L_SafetyNone");
                txtSafety.FontSize = 13;
                btnVerify.Visibility = Visibility.Collapsed;
                return;
            }
            txtSafety.FontSize = 20;
            txtSafety.Text = Privacy.SafetyNumber(CryptoService.SafetyNumber(_crypto.PublicKey, p.PublicKey));
            btnVerify.Visibility = Visibility.Visible;
            btnVerify.Content = Localization.T(p.IsVerified ? "L_Unverify" : "L_MarkVerified");
            btnVerify.Style = (Style)FindResource(p.IsVerified ? "BtnLight" : "BtnSuccess");
        }

        private void btnVerify_Click(object sender, RoutedEventArgs e)
        {
            if (_active is not { } p) return;
            p.IsVerified = !p.IsVerified;
            p.IsNew = false;
            _trust.SetVerified(p.Fingerprint, p.IsVerified);
            RefreshHeader();
            RefreshSafety();
        }

        // =====================================================================
        //  Sending
        // =====================================================================

        private void btnSend_Click(object sender, RoutedEventArgs e) => _ = SendCurrentAsync();

        private void txtInput_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter && (Keyboard.Modifiers & ModifierKeys.Shift) == 0)
            {
                e.Handled = true;
                _ = SendCurrentAsync();
            }
            else if (e.Key == Key.V && (Keyboard.Modifiers & ModifierKeys.Control) != 0)
            {
                try
                {
                    if (Clipboard.ContainsFileDropList())
                    {
                        e.Handled = true;
                        SendFiles(Clipboard.GetFileDropList().Cast<string>().ToList());
                    }
                }
                catch { }
            }
        }

        private async Task SendCurrentAsync()
        {
            string text = txtInput.Text.Trim();
            if (string.IsNullOrEmpty(text)) return;
            if (_active is not { } peer) { SetStatus(Localization.T("L_SelectFirst")); return; }

            txtInput.Clear();
            var item = new ChatItem { Kind = ChatKind.Mine, Text = text, Status = "⏳" };
            AddChat(peer.Fingerprint, item);
            if (!peer.IsConnected) SetStatus(Fmt.F("L_Connecting", peer.Name));
            try
            {
                await Task.Run(() => _messaging.SendTextAsync(peer.Fingerprint, text));
                item.Status = "✓";
            }
            catch (Exception ex)
            {
                item.Status = "✗";
                AddChat(peer.Fingerprint, new ChatItem { Kind = ChatKind.System, Text = Fmt.F("L_SendFail", ex.Message) });
            }
        }

        private void btnFile_Click(object sender, RoutedEventArgs e)
        {
            if (_active is null) { SetStatus(Localization.T("L_SelectFirst")); return; }
            var dialog = new Microsoft.Win32.OpenFileDialog { Title = Localization.T("L_ChooseFile"), Multiselect = true };
            if (dialog.ShowDialog(this) == true) SendFiles(dialog.FileNames);
        }

        private void SendFiles(IEnumerable<string> paths)
        {
            if (_active is not { } peer) { SetStatus(Localization.T("L_SelectFirst")); return; }
            foreach (string path in paths)
            {
                if (Directory.Exists(path))
                {
                    AddChat(peer.Fingerprint, new ChatItem { Kind = ChatKind.System, Text = Fmt.F("L_SkipFolder", Path.GetFileName(path)) });
                    continue;
                }
                try { _files.StartSend(peer.Fingerprint, path); }
                catch (Exception ex) { AddChat(peer.Fingerprint, new ChatItem { Kind = ChatKind.System, Text = Fmt.F("L_SendFail", ex.Message) }); }
            }
        }

        private bool CanDrop(DragEventArgs e) => _active is not null && e.Data.GetDataPresent(DataFormats.FileDrop);

        private void Window_DragEnter(object sender, DragEventArgs e)
        {
            e.Effects = CanDrop(e) ? DragDropEffects.Copy : DragDropEffects.None;
            if (CanDrop(e)) pnlDrop.Visibility = Visibility.Visible;
            e.Handled = true;
        }

        private void Window_DragOver(object sender, DragEventArgs e)
        {
            e.Effects = CanDrop(e) ? DragDropEffects.Copy : DragDropEffects.None;
            e.Handled = true;
        }

        private void Window_DragLeave(object sender, DragEventArgs e) => pnlDrop.Visibility = Visibility.Collapsed;

        private void Window_Drop(object sender, DragEventArgs e)
        {
            pnlDrop.Visibility = Visibility.Collapsed;
            if (CanDrop(e) && e.Data.GetData(DataFormats.FileDrop) is string[] files) SendFiles(files);
        }

        private static TransferViewModel? TransferOf(object sender) => (sender as FrameworkElement)?.DataContext as TransferViewModel;

        private void TransferAccept_Click(object sender, RoutedEventArgs e) { if (TransferOf(sender) is { } t) _ = _files.AcceptAsync(t.Id); }
        private void TransferDecline_Click(object sender, RoutedEventArgs e) { if (TransferOf(sender) is { } t) _ = _files.RejectAsync(t.Id); }
        private void TransferCancel_Click(object sender, RoutedEventArgs e) { if (TransferOf(sender) is { } t) _files.Cancel(t.Id); }

        private void TransferOpen_Click(object sender, RoutedEventArgs e)
        {
            if (TransferOf(sender) is { LocalPath: { } path } && File.Exists(path))
                StartProcess("explorer.exe", $"/select,\"{path}\"");
        }

        // =====================================================================
        //  Sidebar
        // =====================================================================

        private async void btnScan_Click(object sender, RoutedEventArgs e)
        {
            btnScan.IsEnabled = false;
            SetStatus(Localization.T("L_Scanning"));
            try
            {
                await _discovery.ScanAsync();
                await Task.Delay(400);
                int online = _peers.Count(p => p.IsOnline);
                SetStatus(online > 0 ? Fmt.F("L_ScanDone", online) : Localization.T("L_ScanNone"));
            }
            catch (Exception ex) { SetStatus(Fmt.F("L_ScanError", ex.Message)); }
            finally { btnScan.IsEnabled = true; }
        }

        private void txtManual_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) btnConnect_Click(sender, e);
        }

        /// <summary>Accepts "ip", "ip:port", "[v6]:port", "hostname" or a bare port (loopback).</summary>
        private async void btnConnect_Click(object sender, RoutedEventArgs e)
        {
            string input = txtManual.Text.Trim();
            if (string.IsNullOrEmpty(input)) return;

            string host; int port = MessagingService.DefaultPort;
            if (int.TryParse(input, out int onlyPort) && onlyPort is > 0 and < 65536) { host = "127.0.0.1"; port = onlyPort; }
            else if (IPEndPoint.TryParse(input, out var ep) && (input.Contains("]:") || input.Count(c => c == ':') == 1))
            {
                host = ep.Address.ToString();
                port = ep.Port == 0 ? MessagingService.DefaultPort : ep.Port;
            }
            else
            {
                int idx = input.LastIndexOf(':');
                if (idx > 0 && input.IndexOf(':') == idx && int.TryParse(input[(idx + 1)..], out int p2)) { host = input[..idx]; port = p2; }
                else host = input.Trim('[', ']');
            }

            btnConnect.IsEnabled = false;
            SetStatus(Fmt.F("L_Connecting", $"{host}:{port}"));
            try
            {
                var info = await Task.Run(() => _messaging.ConnectAsync(host, port));
                txtManual.Clear();
                OnSessionEstablished(info); // idempotent with the event
                SelectPeer(GetPeer(info.Fingerprint, info.Name));
            }
            catch (PeerUnavailableException ex) when (ex.Reason == CloseReason.SelfConnection)
            {
                SetStatus(Fmt.F("L_ConnectFail", Localization.T("L_SelfConnect")));
            }
            catch (Exception ex) { SetStatus(Fmt.F("L_ConnectFail", ex.Message)); }
            finally { btnConnect.IsEnabled = true; }
        }

        private void btnCopyId_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                Clipboard.SetText(_crypto.Fingerprint);
                SetStatus(Localization.T("L_Copied"));
            }
            catch { }
        }

        private void btnOpenDownloads_Click(object sender, RoutedEventArgs e) => StartProcess("explorer.exe", $"\"{_profile.DownloadDir}\"");

        private void navChat_Click(object sender, RoutedEventArgs e) => ShowSecurity(false);
        private void navSecurity_Click(object sender, RoutedEventArgs e) => ShowSecurity(true);

        private void ShowSecurity(bool security)
        {
            securityView.Visibility = security ? Visibility.Visible : Visibility.Collapsed;
            chatView.Visibility = security ? Visibility.Collapsed : Visibility.Visible;
            securityView.IsShown = security;
            if (security) securityView.MarkSeen();
            navChat.Style = (Style)FindResource(security ? "NavIdle" : "BtnPrimary");
            navSecurity.Style = (Style)FindResource(security ? "BtnPrimary" : "NavIdle");
        }

        private void btnSettings_Click(object sender, RoutedEventArgs e) => settingsView.Open();

        private void btnPrivacy_Click(object sender, RoutedEventArgs e)
        {
            Privacy.Set(!Privacy.Enabled);
            SetStatus(Localization.T(Privacy.Enabled ? "L_PrivacyOn" : "L_PrivacyOff"));
        }

        private void UpdatePrivacyButton()
        {
            btnPrivacy.Content = Privacy.Enabled ? "" : ""; // Hide / View glyphs
            btnPrivacy.Style = (Style)FindResource(Privacy.Enabled ? "BtnPrivacyOn" : "BtnSideIcon");
            btnPrivacy.SetResourceReference(ToolTipProperty, Privacy.Enabled ? "L_PrivacyOnTip" : "L_PrivacyOffTip");
        }

        /// <summary>Re-renders every place that shows an address, identifier or name.</summary>
        private void OnPrivacyChanged()
        {
            UpdatePrivacyButton();
            settingsView.SyncPrivacySwitch();
            UpdateIdentityCard();
            foreach (var p in _peers) p.RefreshTexts();
            foreach (var t in _transfers.Values) t.RefreshTexts();
            lstMessages.Items.Refresh();
            RefreshHeader();
            if (pnlSafety.Visibility == Visibility.Visible) RefreshSafety();
            txtStatus.Text = Privacy.Mask(_rawStatus ?? Localization.T("L_StatusReady"));
            securityView.RefreshPrivacy();
        }

        private void OnLanguageChanged()
        {
            securityView.RefreshTexts();
            foreach (var p in _peers) p.RefreshTexts();
            foreach (var t in _transfers.Values) t.RefreshTexts();
            UpdatePeerCount();
            UpdateIdentityCard();
            RefreshHeader();
            if (pnlSafety.Visibility == Visibility.Visible) RefreshSafety();
        }

        // =====================================================================
        //  Status
        // =====================================================================

        private void UpdateIdentityCard()
        {
            txtMyName.Text = Privacy.Name(_profile.DisplayName);
            var ifaces = _discovery.Interfaces;
            txtIP.Text = Privacy.Mask(_discovery.Primary?.Address.ToString() ?? "127.0.0.1");
            txtIP.ToolTip = Privacy.Mask(Localization.T("L_InterfacesTip") + "\n" + (ifaces.Count == 0 ? "—" : string.Join("\n", ifaces.Select(i => "• " + i))));
            txtFingerprint.Text = Privacy.Mask(_crypto.Fingerprint);
            string storage = _crypto.Storage == KeyStorage.Tpm ? "🔐 TPM 2.0" : "🔑 DPAPI";
            string pq = MessagingService.PostQuantumAvailable ? "ML-KEM-768 ✓" : "ECDHE only";
            txtPorts.Text = $"TCP :{_messaging.ListenPort}  UDP :{DiscoveryService.DefaultPort}" +
                            (_discovery.ListeningOnSharedPort ? "" : " (✗)") + $"  ·  {ifaces.Count} NIC\n{storage}  ·  {pq}";
        }

        private void UpdatePeerCount()
        {
            int online = _peers.Count(p => p.IsOnline);
            txtOnlineCount.Text = online > 0 ? Fmt.F("L_OnlineCount", online) : "";
        }

        private void UpdateNetStats()
        {
            long sent = _messaging.BytesSent, recv = _messaging.BytesReceived;
            double dt = Math.Max(0.001, (DateTime.UtcNow - _lastStatsAt).TotalSeconds);
            double up = (sent - _lastSent) / dt, down = (recv - _lastRecv) / dt;
            _lastSent = sent; _lastRecv = recv; _lastStatsAt = DateTime.UtcNow;
            txtNetStats.Text = $"{_messaging.SessionCount} session(s)   ↑ {Fmt.Bytes(up)}/s  ↓ {Fmt.Bytes(down)}/s   Σ ↑ {Fmt.Bytes(sent)}  ↓ {Fmt.Bytes(recv)}";
        }

        private string? _rawStatus;

        private void SetStatus(string text)
        {
            _rawStatus = text;
            txtStatus.Text = Privacy.Mask(text);
        }

        /// <summary>Flash the taskbar button without stealing focus.</summary>
        private void FlashIfInactive()
        {
            if (IsActive || !AppSettings.Current.FlashTaskbar) return;
            try
            {
                var info = new NativeMethods.FLASHWINFO
                {
                    cbSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.FLASHWINFO>(),
                    hwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle,
                    dwFlags = NativeMethods.FLASHW_TRAY | NativeMethods.FLASHW_TIMERNOFG,
                };
                NativeMethods.FlashWindowEx(ref info);
            }
            catch { }
        }

        private static class NativeMethods
        {
            public const uint FLASHW_TRAY = 0x2, FLASHW_TIMERNOFG = 0xC;

            [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
            public struct FLASHWINFO
            {
                public uint cbSize;
                public IntPtr hwnd;
                public uint dwFlags;
                public uint uCount;
                public uint dwTimeout;
            }

            [System.Runtime.InteropServices.DllImport("user32.dll")]
            [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
            public static extern bool FlashWindowEx(ref FLASHWINFO pwfi);
        }

        private static void StartProcess(string file, string args)
        {
            try { Process.Start(new ProcessStartInfo(file, args) { UseShellExecute = true }); }
            catch { }
        }

        protected override void OnClosed(EventArgs e)
        {
            _statsTimer.Stop();
            securityView.Shutdown();
            _canary.Dispose();
            _monitor.Dispose();
            _linkTest.Dispose();
            _files.Dispose();
            _discovery.Dispose();   // UDP Bye
            _messaging.Dispose();   // TCP Bye per session
            _crypto.Dispose();
            _profile.Dispose();
            base.OnClosed(e);
        }
    }
}
