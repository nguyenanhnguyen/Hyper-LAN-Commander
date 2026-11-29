# Hyper-LAN Commander

**A post-quantum secure LAN workbench: encrypted peer-to-peer messaging and file transfer, plus a Security Center that audits the network, detects attacks, inspects every packet, and attacks its own protocol to prove the defenses.**

Windows 10/11 · .NET 8 · WPF · built only on OS cryptography (CNG, TPM 2.0, DPAPI). No third-party crypto or networking libraries.

---

## Highlights

- **Hybrid post-quantum key exchange.** ECDHE-P256 + ML-KEM-768 (FIPS 203), the same construction as `SecP256r1MLKEM768` in TLS. The session stays secret if either primitive holds.
- **Hardware-bound identity.** The ECDSA P-256 identity key is generated inside the TPM 2.0 and cannot be exported. DPAPI is the fallback.
- **TLS 1.3-grade record layer.**
  - AES-256-GCM with counter nonces and a separate key per direction.
  - KeyUpdate ratchet every 64 MB or 10 minutes.
  - Content type hidden and length padded.
- **Authenticated discovery.** Every LAN announcement is signed and replay-protected.
- **Zero trust.** Lockdown mode admits only identities whose safety number was verified.
- **Measured, not claimed.** 19 live attacks against the protocol, 26 integration tests, all passing.

## Protocol (HLC3)

| Layer | Mechanism | Reference |
|---|---|---|
| Identity | ECDSA P-256, fingerprint = SHA-256(SPKI)[0..8], TPM-resident | FIDO2 / passkey model |
| Key exchange | Ephemeral ECDHE-P256 ‖ ML-KEM-768, HKDF-SHA256 salted with the transcript hash | draft-ietf-tls-ecdhe-mlkem, FIPS 203 |
| Authentication | Each side signs the full transcript (both Hellos + KEM ciphertext) | SIGMA, TLS 1.3 CertificateVerify |
| Records | AES-256-GCM, implicit 64-bit counter nonce, header as AAD | TLS 1.3 record layer |
| Rekey | One-way HKDF ratchet, old key erased | TLS 1.3 KeyUpdate |
| Padding | `payload ‖ type ‖ zeros`, control traffic bucketed to 64 B and up | TLS 1.3 inner plaintext |
| Trust | TOFU store, name-change warnings, 30-digit safety numbers | SSH known_hosts, Signal |
| Discovery | ECDSA-signed UDP, ±5 min window, monotonic timestamps, per-IP rate and identity caps, every NIC | mDNS/SSDP + authentication |

```
I → R  Hello{IdI, EphI, NonceI, suites, ML-KEM ekI}
R → I  Hello{IdR, EphR, NonceR, suites}
R → I  Kem{ct}                         (ct, ss) = ML-KEM.Encaps(ekI)
       th = SHA-256(helloI ‖ helloR ‖ ct);  keys = HKDF(salt = th, ECDH ‖ ss)
I ↔ R  Sealed{Auth = ECDSA(th ‖ role)}   → key confirmation + mutual authentication
```

**Transport.**
- Peers are addressed by fingerprint; IP addresses are only hints. Multiple addresses are raced with Happy Eyeballs (RFC 8305).
- Two priority queues per connection keep chat at about 1 ms latency while a file transfer saturates the link.
- A 3 s heartbeat plus TCP keepalive detects dead links.
- Admission control runs before any cryptographic work: at most 16 unauthenticated connections per source IP (32 overall) and 30 handshakes per IP per 10 s. This stops floods, slowloris and attempts to exhaust the TPM.

**File transfer.**
- Consent-first: no data byte moves before the receiver accepts.
- `.part` files are bound to the file version, and writes use idempotent offsets.
- Resume after a link drop is automatic and transparent to the user.
- The receiver confirms the end-to-end SHA-256 of the whole file.
- Received files are tagged with Mark-of-the-Web, so SmartScreen and Office Protected View still apply.
- Remote file and host names are stripped of paths, DOS device names and bidi/format characters, which blocks the `invoice‮fdp.exe` extension-spoofing trick.

## Security Center

| Module | What it does |
|---|---|
| **Attack Lab** | Runs 19 attacks through a record-aware MITM proxy on loopback, isolated from real sessions |
| **Protocol Inspector** | Live view of every record (handshake, KEM, nonce, key generation, padded size). An *eavesdropper view* shows only what is visible on the wire |
| **LAN Audit** | ICMP sweep, ARP table, TCP connect scan. Probes check banners, TLS certificates and versions, SMBv1 (MS17-010 class), unauthenticated Redis, and Basic-auth over HTTP |
| **Threat Monitor** | ARP-spoofing IDS: gateway MAC change, foreign MAC on the gateway IP, proxy-ARP detection, new devices, gateway or DNS changes |
| **Canary ports** | Opt-in decoys on 21/23/1433/3306/5900/6379/9200. Any touch from another host raises an alert |
| **This Device** | Listening sockets with owning process, firewall state per profile, network category, Wi-Fi security, CIS checks (LLMNR/NBT-NS, SMBv1, SMB signing, RDP/NLA) |
| **Tools** | Ping, traceroute, DNS, and an encrypted link test (RTT, RFC 3550 jitter, throughput) |
| **Report** | Single-file HTML report with findings, Attack Lab evidence and the event log |

Audits are non-intrusive:
- Only private and link-local ranges (default /24, maximum /22) are scanned.
- An explicit authorization checkbox is required.
- No credential guessing and no exploit payloads.

## Attack Lab results

All 19 attacks blocked in about 21 s (`dotnet run --project tests/HlcTests -- security`).

| Attack | Defense | Evidence |
|---|---|---|
| Passive eavesdropping | AEAD on every record | 0 plaintext hits, entropy ≈ 7.9 bits/byte |
| Traffic analysis (message length) | Bucket padding | Chat of 1–44 chars and heartbeats → 1 wire size (85 B) |
| Bit-flip, replay, deletion, reordering, injection | GCM tag and counter nonce | Session closed, 0 corrupted or duplicate messages |
| Active MITM key substitution | Signed transcript | `AuthFailed` on both sides, 0 user bytes sent |
| Impersonation (hijacked address, same name) | Fingerprint check | `IdentityMismatch`, impostor received nothing |
| Version downgrade | No fallback, signed transcript | `ProtocolError` |
| **Post-quantum downgrade** (ML-KEM stripped in both directions) | Suites inside the signed transcript | `AuthFailed`, no classical session established |
| **Harvest-now-decrypt-later** (attacker is given the ECDH secret) | Hybrid ML-KEM | Control session (ECDH only): decrypted. Hybrid session: 0 bytes recovered |
| Forward secrecy (both long-term keys stolen) | Ephemeral secrets only | 16 key-recovery attempts, 0 succeeded |
| Discovery spoofing and replay | Signed, fresh, monotonic packets | 6/6 forged packets dropped |
| Sybil flood (200 validly signed fake peers) | 4 identities per IP, 256 total, per-IP packet rate limit before verification | 200 fakes → 4 listed |
| Zero-trust lockdown | Allowlist after authentication | Unverified peer refused; admitted once verified |
| Oversized frames (2 GB) | Length checked before allocation | Closed in < 10 ms, Δalloc < 0.3 MB |
| Connection flood + slowloris | Per-IP cap and handshake deadline | 24/40 refused, legitimate user served in 5 ms |
| Fuzzing (48 malformed streams) | Defensive parser | 48/48 closed, service healthy |

## Getting started

**Requirements:**
- Windows 10/11 and .NET SDK 8 or newer.
- ML-KEM needs Windows 11 24H2 or later. Older systems negotiate classical ECDHE automatically.

```bash
git clone https://github.com/<your-username>/Hyper-LAN-Commander.git
cd Hyper-LAN-Commander/networkApp
dotnet run
```

- Allow the firewall prompt on first launch (UDP 8888, TCP 8889).
- Start the app twice to get two independent identities on one PC; they discover each other within a second.
- Optional environment variables: `HLC_PROFILE`, `HLC_PORT`, `HLC_NAME`, `HLC_NO_TPM=1`.

```bash
dotnet run --project tests/HlcTests              # 26 integration tests (real sockets, real crypto)
dotnet run --project tests/HlcTests -- security  # Attack Lab, host audit, ARP, LAN probe, link test
dotnet run --project tests/HlcTests -- bench     # handshake latency, transfer MB/s (SHA-256 checked), scan and audit time
```

## Project structure

```
networkApp/
├── Networking/   Protocol · SecureChannel (HLC3 handshake, CipherState) · MlKem (CNG) · TextGuard · RateLimiter
├── Services/     Messaging · Discovery · FileTransfer · Crypto (TPM/DPAPI identity) · TrustStore · AppProfile
├── Security/     SecurityLab · LanScanner · ThreatMonitor · CanaryService · HostAudit · NetTools
│                 SecurityPolicy · SecurityLog · ReportExporter · Knowledge · NetNative (iphlpapi)
├── UI/           SecurityCenterView · view models
└── MainWindow    chat, transfers, orchestration
tests/HlcTests/   integration and security test runner
```

## Limitations

- Record timing and bulk sizes remain observable. There is no cover traffic.
- Authentication is classical (ECDSA). A post-quantum signature (ML-DSA) is unnecessary against harvest-now-decrypt-later, and is planned once peers can rely on it.
- The ARP monitor needs a clean baseline. Poisoning that is already active at startup can only be flagged by comparison with the router's label.
- Discovery cannot cross Wi-Fi client isolation. This is detected and explained.

## License

MIT
