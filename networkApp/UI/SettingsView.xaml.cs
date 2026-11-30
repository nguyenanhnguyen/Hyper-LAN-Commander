using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace networkApp
{
    /// <summary>Settings overlay. Every change is applied and saved immediately; there is no Apply button.</summary>
    public partial class SettingsView : UserControl
    {
        public event Action? LanguageChanged;
        public event Action? Closed;

        private bool _loading;

        public SettingsView() => InitializeComponent();

        public void Open()
        {
            var s = AppSettings.Current;
            _loading = true;
            chkPrivacy.IsChecked = Privacy.Enabled;
            chkStartup.IsChecked = s.PrivacyOnStartup;
            chkIp.IsChecked = s.HideAddresses;
            chkMac.IsChecked = s.HideMacs;
            chkId.IsChecked = s.HideIdentities;
            chkNet.IsChecked = s.HideNetworkNames;
            chkDev.IsChecked = s.HideDeviceNames;
            chkReports.IsChecked = s.PrivacyInReports;
            chkFlash.IsChecked = s.FlashTaskbar;
            _loading = false;
            RefreshLanguageButtons();
            Visibility = Visibility.Visible;
            Focus();
        }

        public void SyncPrivacySwitch()
        {
            _loading = true;
            chkPrivacy.IsChecked = Privacy.Enabled;
            _loading = false;
        }

        private void RefreshLanguageButtons()
        {
            bool en = Localization.Current == Localization.EN;
            btnEn.Style = (Style)FindResource(en ? "SegmentOn" : "Segment");
            btnVi.Style = (Style)FindResource(en ? "Segment" : "SegmentOn");
        }

        private void Lang_Click(object sender, RoutedEventArgs e)
        {
            string code = (string)((Button)sender).Tag;
            if (code == Localization.Current) return;
            Localization.Apply(code);
            RefreshLanguageButtons();
            LanguageChanged?.Invoke();
        }

        // Checked/Unchecked (not Click) so keyboard, screen readers and UI Automation all apply the change.
        private void Privacy_Changed(object sender, RoutedEventArgs e)
        {
            if (!_loading && Privacy.Enabled != (chkPrivacy.IsChecked == true)) Privacy.Set(chkPrivacy.IsChecked == true);
        }

        private void Option_Changed(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            var s = AppSettings.Current;
            s.PrivacyOnStartup = chkStartup.IsChecked == true;
            s.HideAddresses = chkIp.IsChecked == true;
            s.HideMacs = chkMac.IsChecked == true;
            s.HideIdentities = chkId.IsChecked == true;
            s.HideNetworkNames = chkNet.IsChecked == true;
            s.HideDeviceNames = chkDev.IsChecked == true;
            s.PrivacyInReports = chkReports.IsChecked == true;
            s.FlashTaskbar = chkFlash.IsChecked == true;
            s.Save();
            Privacy.NotifySettingsChanged();
        }

        private void Close()
        {
            Visibility = Visibility.Collapsed;
            Closed?.Invoke();
        }

        private void Close_Click(object sender, RoutedEventArgs e) => Close();
        private void Backdrop_MouseLeftButtonDown(object sender, MouseButtonEventArgs e) => Close();

        private void Root_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key != Key.Escape) return;
            e.Handled = true;
            Close();
        }
    }
}
