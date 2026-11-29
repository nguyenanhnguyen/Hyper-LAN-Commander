using System;
using System.Collections.Generic;
using System.Linq;

namespace networkApp.Security
{
    public enum SecurityCategory { Protocol, Arp, Network, Lan, Device, Identity }

    /// <summary>A security event (one SIEM-style log line).</summary>
    public sealed record SecurityEvent(DateTime Time, Severity Severity, SecurityCategory Category, string Title, string Detail)
    {
        public string TimeText => Time.ToString("HH:mm:ss");
        public string SeverityText => Knowledge.SeverityLabel(Severity);
    }

    /// <summary>Central, thread-safe security event log. Persistent conditions are deduplicated; new ones are never dropped.</summary>
    public sealed class SecurityLog
    {
        private readonly List<SecurityEvent> _events = new();
        private readonly Dictionary<string, DateTime> _dedupe = new();
        private readonly object _lock = new();

        public event Action<SecurityEvent>? Added;

        /// <summary>Adds an event; the same <paramref name="dedupeKey"/> is logged once per <paramref name="dedupeWindow"/> (default 10 min).</summary>
        public void Add(Severity sev, SecurityCategory cat, string title, string detail, string? dedupeKey = null,
                        TimeSpan? dedupeWindow = null)
        {
            var ev = new SecurityEvent(DateTime.Now, sev, cat, title, detail);
            lock (_lock)
            {
                if (dedupeKey is not null)
                {
                    if (_dedupe.TryGetValue(dedupeKey, out var last) && DateTime.Now - last < (dedupeWindow ?? TimeSpan.FromMinutes(10)))
                        return;
                    _dedupe[dedupeKey] = DateTime.Now;
                }
                _events.Add(ev);
                if (_events.Count > 5000) _events.RemoveRange(0, 1000);
            }
            try { Added?.Invoke(ev); } catch { }
        }

        public IReadOnlyList<SecurityEvent> Snapshot()
        {
            lock (_lock) return _events.ToList();
        }
    }
}
