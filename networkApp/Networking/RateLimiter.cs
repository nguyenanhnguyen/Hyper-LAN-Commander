using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace networkApp
{
    /// <summary>
    /// Sliding-window rate limiter keyed by address. Principle: throttle before doing any
    /// expensive work (signature verification, TPM signing). Idle keys are pruned, so memory
    /// stays bounded under address spoofing.
    /// </summary>
    internal sealed class RateLimiter
    {
        private readonly int _limit;
        private readonly long _windowMs;
        private readonly Dictionary<IPAddress, Queue<long>> _hits = new();
        private long _lastPrune;

        public RateLimiter(int limit, TimeSpan window)
        {
            _limit = limit;
            _windowMs = (long)window.TotalMilliseconds;
        }

        public bool TryAcquire(IPAddress key)
        {
            long now = Environment.TickCount64;
            lock (_hits)
            {
                if (now - _lastPrune > _windowMs)
                {
                    foreach (var k in _hits.Where(kv => kv.Value.Count == 0 || now - kv.Value.Last() > _windowMs).Select(kv => kv.Key).ToList())
                        _hits.Remove(k);
                    _lastPrune = now;
                }
                if (!_hits.TryGetValue(key, out var q)) _hits[key] = q = new Queue<long>();
                while (q.Count > 0 && now - q.Peek() > _windowMs) q.Dequeue();
                if (q.Count >= _limit) return false;
                q.Enqueue(now);
                return true;
            }
        }
    }
}
