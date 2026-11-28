using System;
using System.IO;
using System.Text.Json;

namespace networkApp.Security
{
    /// <summary>
    /// Persisted security policy. Principle: secure defaults, explicit opt-in for anything
    /// that changes reachability (lockdown) or opens sockets (canaries).
    /// </summary>
    public sealed class SecurityPolicy
    {
        /// <summary>Zero-trust: only identities the user verified (safety number) may connect.</summary>
        public bool Lockdown { get; set; }
        /// <summary>Refuse sessions without the hybrid post-quantum key exchange.</summary>
        public bool RequirePostQuantum { get; set; }
        /// <summary>Run decoy listeners that alert on any touch (scan / lateral-movement tripwire).</summary>
        public bool CanaryPorts { get; set; }

        private string? _path;

        public static SecurityPolicy Load(string dataDir)
        {
            string path = Path.Combine(dataDir, "policy.json");
            SecurityPolicy p;
            try { p = File.Exists(path) ? JsonSerializer.Deserialize<SecurityPolicy>(File.ReadAllText(path)) ?? new() : new(); }
            catch { p = new(); }
            p._path = path;
            return p;
        }

        public void Save()
        {
            if (_path is null) return;
            try { AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true })); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[policy] {ex.Message}"); }
        }
    }
}
