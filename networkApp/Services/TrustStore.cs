using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace networkApp
{
    /// <summary>
    /// Persistent TOFU store (SSH known_hosts / Signal model) in known_peers.json.
    /// Remembers first contact, warns when a known name presents a new key, marks "verified" only
    /// after a safety-number comparison, and never ties trust to an IP (DHCP reassignment is not an attack).
    /// </summary>
    public sealed class TrustStore
    {
        public sealed class KnownPeer
        {
            public string Fingerprint { get; set; } = "";
            public string Name { get; set; } = "";
            public byte[]? PublicKey { get; set; }
            public DateTime FirstSeen { get; set; }
            public DateTime LastSeen { get; set; }
            public string? LastAddress { get; set; }
            public int LastPort { get; set; }
            public bool Verified { get; set; }
            public bool Superseded { get; set; }
        }

        public sealed record Observation(bool IsNew, KnownPeer Peer, KnownPeer? Conflict);

        private readonly string _path;
        private readonly object _lock = new();
        private readonly Dictionary<string, KnownPeer> _peers;

        public TrustStore(string dataDir)
        {
            _path = Path.Combine(dataDir, "known_peers.json");
            _peers = Load(_path);
        }

        private static Dictionary<string, KnownPeer> Load(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    var list = JsonSerializer.Deserialize<List<KnownPeer>>(File.ReadAllText(path));
                    if (list is not null)
                        return list.Where(p => !string.IsNullOrEmpty(p.Fingerprint))
                                   .GroupBy(p => p.Fingerprint)
                                   .ToDictionary(g => g.Key, g => g.First());
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[Trust] load failed: {ex.Message}");
            }
            return new Dictionary<string, KnownPeer>();
        }

        private void SaveLocked()
        {
            try
            {
                AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(_peers.Values.ToList(),
                    new JsonSerializerOptions { WriteIndented = true }));
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[Trust] save failed: {ex.Message}");
            }
        }

        /// <summary>Records an authenticated session (valid handshake signature) with this identity.</summary>
        public Observation Observe(string fingerprint, string name, byte[] publicKey, string? address, int port)
        {
            lock (_lock)
            {
                bool isNew = !_peers.TryGetValue(fingerprint, out KnownPeer? peer);
                KnownPeer? conflict = null;

                if (isNew)
                {
                    conflict = _peers.Values.FirstOrDefault(p =>
                        !p.Superseded && p.Fingerprint != fingerprint &&
                        string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));
                    if (conflict is not null) conflict.Superseded = true;

                    peer = new KnownPeer { Fingerprint = fingerprint, FirstSeen = DateTime.Now };
                    _peers[fingerprint] = peer;
                }

                peer!.Name = name;
                peer.PublicKey = publicKey;
                peer.LastSeen = DateTime.Now;
                peer.LastAddress = address;
                peer.LastPort = port;
                peer.Superseded = false;
                SaveLocked();
                return new Observation(isNew, peer, conflict);
            }
        }

        public void SetVerified(string fingerprint, bool verified)
        {
            lock (_lock)
            {
                if (_peers.TryGetValue(fingerprint, out var p))
                {
                    p.Verified = verified;
                    SaveLocked();
                }
            }
        }

        public KnownPeer? Get(string fingerprint)
        {
            lock (_lock) return _peers.TryGetValue(fingerprint, out var p) ? p : null;
        }

        public IReadOnlyList<KnownPeer> Recent(TimeSpan maxAge)
        {
            lock (_lock)
                return _peers.Values.Where(p => !p.Superseded && DateTime.Now - p.LastSeen <= maxAge).ToList();
        }
    }
}
