# Hyper-LAN Commander

Encrypted peer-to-peer messaging and file transfer for a local network, with a Security Center that audits the LAN, watches for ARP and discovery attacks, shows every protocol record, and runs attacks against its own protocol.

Windows 10/11 · .NET 8 · WPF. Cryptography comes from the OS only (CNG, TPM 2.0, DPAPI); there are no third-party crypto or networking libraries.

![Chat with an incoming 1.5 GB transfer, privacy mode on](assets/screenshots/chat.png)

## Overview

- **Hybrid post-quantum key exchange.** ECDHE-P256 combined with ML-KEM-768 (FIPS 203), the same construction as `SecP256r1MLKEM768` in TLS. The session key stays secret as long as either primitive is unbroken.
- **Hardware-bound identity.** The ECDSA P-256 identity key is generated in the TPM 2.0 and cannot be exported. Machines without a TPM use a DPAPI-protected key.
- **Record layer modelled on TLS 1.3.** AES-256-GCM with counter nonces and one key per direction, a key ratchet every 64 MB or 10 minutes, and the content type hidden inside padded records.
- **Signed discovery.** LAN announcements are signed by the identity key, time-bounded and replay-checked.
- **Lockdown mode.** When enabled, only identities whose safety number was compared are accepted.
- **Privacy mode.** One click masks IP and MAC addresses, identity fingerprints, safety numbers and Wi-Fi or host names everywhere in the window and in exported reports, so screenshots and screen shares are safe to post.
- **Tests.** 26 integration tests over real sockets and real cryptography, and 19 Attack Lab scenarios. All pass.

## Protocol (HLC3)

| Layer | Mechanism | Reference |
|---|---|---|
| Identity | ECDSA P-256; fingerprint = SHA-256(SPKI)[0..8]; key held in the TPM | FIDO2 / passkey model |
| Key exchange | Ephemeral ECDHE-P256 ‖ ML-KEM-768, HKDF-SHA256 salted with the transcript hash | draft-ietf-tls-ecdhe-mlkem, FIPS 203 |
| Authentication | Each side signs the transcript (both Hellos and the KEM ciphertext) | SIGMA, TLS 1.3 CertificateVerify |
| Records | AES-256-GCM, implicit 64-bit counter nonce, header as AAD | TLS 1.3 record layer |
| Rekey | One-way HKDF ratchet; the previous key is erased | TLS 1.3 KeyUpdate |
| Padding | `payload ‖ type ‖ zeros`; control records rounded up to 64, 128, 256 … 4096 bytes | TLS 1.3 inner plaintext |
| Trust | Trust on first use, name-change warnings, 30-digit safety numbers | SSH known_hosts, Signal |
| Discovery | ECDSA-signed UDP, ±5 min window, monotonic timestamps, per-IP rate and identity caps, every NIC | mDNS/SSDP with authentication |

```
I → R  Hello{IdI, EphI, NonceI, suites, ML-KEM ekI}
R → I  Hello{IdR, EphR, NonceR, suites}
R → I  Kem{ct}                         (ct, ss) = ML-KEM.Encaps(ekI)
       th = SHA-256(helloI ‖ helloR ‖ ct);  keys = HKDF(salt = th, ECDH ‖ ss)
I ↔ R  Sealed{Auth = ECDSA(th ‖ role)}   key confirmation and mutual authentication
```

**Transport**
- Peers are addressed by fingerprint. IP addresses are only hints; when a peer has several, they are tried with Happy Eyeballs (RFC 8305).
- Each connection has two send queues. Chat and control records go ahead of file data; in the tests, chat latency during a full-speed transfer is 2–4 ms.
- A 3 s heartbeat and TCP keepalive detect dead links; 12 s of silence closes the connection.
- Admission control runs before any cryptographic work: at most 16 unauthenticated connections per source IP, 32 overall, and 30 handshakes per IP per 10 s. Each handshake costs a TPM signature (about 90 ms), so this also protects the TPM.

**File transfer**
- The receiver accepts each file before any data is sent.
- `.part` files are tied to the file version (size and modification time), and chunks are written at absolute offsets, so a duplicate chunk changes nothing.
- After a dropped link the sender reconnects and resumes without asking the user again.
- The receiver checks the SHA-256 of the whole file before renaming the `.part`.
- Received files get a Mark-of-the-Web (`Zone.Identifier`, ZoneId 3), so SmartScreen and Office Protected View treat them like downloads.
- Remote file and host names are stripped of paths, DOS device names and bidi/format characters, which blocks the `invoice‮fdp.exe` extension trick.

## Security Center

| Module | What it does |
|---|---|
| **Attack Lab** | Runs 19 attacks through a record-aware MITM proxy on loopback, separate from real sessions |
| **Protocol Inspector** | Live list of records (handshake, KEM, nonce, key generation, padded size). The eavesdropper view shows only what is visible on the wire |
| **LAN Audit** | ICMP sweep, ARP table, TCP connect scan; probes for banners, TLS certificates and versions, SMBv1 (MS17-010 class), Redis without auth, HTTP Basic auth over cleartext |
| **Threat Monitor** | ARP watch: gateway MAC change, foreign MAC on the gateway IP, proxy ARP, new devices, gateway or DNS changes |
| **Canary ports** | Optional decoy listeners on 21/23/1433/2323/3306/5900/6379/9200; a connection from another host raises an alert |
| **This Device** | Listening sockets with owning process, firewall state per profile, network category, Wi-Fi security, CIS checks (LLMNR/NBT-NS, SMBv1, SMB signing, RDP/NLA) |
| **Tools** | Ping, traceroute, DNS lookup, and a link test over the encrypted session (RTT, RFC 3550 jitter, throughput) |
| **Report** | One HTML file with findings, Attack Lab evidence and the event log |

The LAN audit only scans private and link-local ranges (/24 by default, /22 at most), requires an explicit authorization checkbox, and does not guess credentials or send exploit payloads.

| Overview | Attack Lab |
|---|---|
| ![Security Center overview](assets/screenshots/security-overview.png) | ![Attack Lab results](assets/screenshots/attack-lab.png) |
| **Protocol Inspector** | **LAN Audit** |
| ![Protocol Inspector showing the hybrid handshake](assets/screenshots/protocol-inspector.png) | ![LAN audit of a host-only network](assets/screenshots/lan-audit.png) |

## Privacy mode and settings

The eye button in the sidebar switches privacy mode on and off; the gear button opens Settings.

- Masking happens only where text is displayed or exported. Stored data is unchanged, so copying an ID, connecting and verifying still use the real values.
- IP addresses (with their port), MAC addresses and fingerprints are replaced by aliases such as `IP-7C1E`, `MAC-91AB` and `ID-4F2A`. An alias is an HMAC-SHA256 of the value under a key generated when the app starts: it contains nothing of the real value, stays the same within a session so rows remain distinguishable, and changes on the next start so screenshots cannot be linked. Only the wildcard `0.0.0.0` is shown as is.
- Safety numbers and session IDs are hidden entirely; Wi-Fi, network and host names are replaced without keeping their first letter or length.
- Each category can be switched off separately: IP addresses, MAC addresses, identifiers, Wi-Fi/network/host names, and device names (off by default, because Windows computer names often contain the owner's name).
- Settings also hold the language (English or Vietnamese), whether privacy mode starts on, whether exported reports are masked, and taskbar notifications. They are saved to `%AppData%\HyperLAN\settings.json`.

![Settings with privacy options](assets/screenshots/settings-privacy.png)

## Attack Lab results

`dotnet run --project tests/HlcTests -- security` runs all 19 scenarios in about 22 s. Every scenario is blocked.

| Attack | Defense | Result |
|---|---|---|
| Passive eavesdropping | AEAD on every record | 0 plaintext matches; ciphertext entropy 7.92 bits/byte |
| Traffic analysis (message length) | Bucket padding | Chat messages of 1–43 characters and heartbeats all appear as one 85-byte record |
| Bit flip, replay, deletion, reordering, injection | GCM tag and counter nonce | Session closed; 0 corrupted or duplicated messages delivered |
| Active MITM key substitution | Signed transcript | `AuthFailed` on both sides; no user data sent |
| Impersonation (hijacked address, same name) | Fingerprint check | `IdentityMismatch`; the impostor receives nothing |
| Version downgrade | No fallback; version in the signed transcript | `ProtocolError` |
| Post-quantum downgrade (ML-KEM stripped both ways) | Suite lists in the signed transcript | `AuthFailed`; no classical session is created |
| Harvest now, decrypt later (attacker given the ECDH secret) | Hybrid ML-KEM | Control session with ECDH only: decrypted. Hybrid session: 0 bytes recovered |
| Forward secrecy (both long-term keys stolen) | Ephemeral secrets only | 0 of 16 key-recovery attempts succeed |
| Discovery spoofing and replay | Signed, fresh, monotonic packets | 6 of 6 forged packets dropped |
| Sybil flood (200 validly signed fake peers) | 4 identities per IP, 256 total; per-IP rate limit before signature check | 4 of 200 listed |
| Unknown identity under Lockdown | Allowlist checked after authentication | Refused; accepted once verified |
| Oversized frames (headers claiming up to 2 GB) | Length checked before allocation | Closed within 1 ms; 76–250 KB allocated in total across runs |
| Connection flood and slowloris | Per-IP cap, 6 s handshake deadline | 24 of 40 refused at once; a legitimate client still connects (9–26 ms across runs) |
| Fuzzing (48 malformed streams) | Parser closes only the offending connection | 48 of 48 closed; service stays up |

## Performance

`dotnet run --project tests/HlcTests -- bench` on an i5-13420H laptop with 32 GB RAM, over loopback. Ranges cover several runs.

| Measurement | Result |
|---|---|
| First message to a peer with no open session (dial, handshake, deliver) | 5–8 ms with a software key; 77–91 ms with a TPM key (dominated by the TPM signature) |
| 512 MB file transfer, including encryption, disk writes and SHA-256 check | 300–390 MB/s |
| LAN audit of a /24 (one live host, 3 open ports) | about 1.4 s |
| Discovery packet sign and verify | about 2.2 ms |
| Local device audit | 130–160 ms |

The chat view virtualizes its list, so only visible messages are rendered; 400 messages produce about 10 UI elements.

## Getting started

Requirements: Windows 10/11 and the .NET SDK 8 or newer. ML-KEM needs Windows 11 24H2 or later; older systems negotiate classical ECDHE.

```bash
git clone https://github.com/nguyenanhnguyen/Hyper-LAN-Commander.git
cd Hyper-LAN-Commander/networkApp
dotnet run
```

- Allow the firewall prompt on first launch (UDP 8888, TCP 8889).
- A second instance on the same PC gets its own identity and profile, so two windows behave like two machines.
- Optional environment variables: `HLC_PROFILE`, `HLC_PORT`, `HLC_NAME`, `HLC_NO_TPM=1`.

```bash
dotnet run --project tests/HlcTests              # 26 integration tests
dotnet run --project tests/HlcTests -- security  # Attack Lab, host audit, ARP, LAN probe, link test
dotnet run --project tests/HlcTests -- bench     # performance measurements
```

Messaging tests bind to 127.0.0.1; the discovery test uses a random private UDP port so a running copy of the app is not disturbed. Test identities are created under `%TEMP%` and deleted afterwards.

## Project structure

```
networkApp/
├── Networking/   Protocol · SecureChannel (HLC3 handshake, CipherState) · MlKem (CNG) · TextGuard · RateLimiter
├── Services/     Messaging · Discovery · FileTransfer · Crypto (TPM/DPAPI identity) · TrustStore · AppProfile
├── Security/     SecurityLab · LanScanner · ThreatMonitor · CanaryService · HostAudit · NetTools
│                 SecurityPolicy · SecurityLog · ReportExporter · Knowledge · NetNative (iphlpapi)
├── UI/           SecurityCenterView · SettingsView · Privacy (display masking) · view models
└── MainWindow    chat, transfers, wiring between services and UI
tests/HlcTests/   integration tests, security suite, benchmarks
assets/           README screenshots (taken with privacy mode on)
```

## Limitations

- Record timing and bulk transfer sizes are still observable; there is no cover traffic.
- Authentication is classical (ECDSA). Harvest-now-decrypt-later only threatens key exchange, so ML-DSA signatures are deferred until both peers can rely on OS support.
- The ARP monitor needs a clean baseline. Poisoning that is already active at startup is only detectable by comparing with the MAC printed on the router.
- Discovery cannot cross Wi-Fi client isolation. The app detects this case and says so.

## License

MIT
