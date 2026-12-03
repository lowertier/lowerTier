# Mandatory post-quantum key exchange

All LT peer and relay Noise sessions and remote-control Noise sessions require
X25519 + ML-KEM-768 using Snow's HFS extension and AWS-LC's ML-KEM implementation.
The Noise protocol name binds the new suite into the transcript. Relay wire
version and TLS transport-binding contexts have changed. There is no
classical-only retry. Update all nodes together.

LT TLS clients and servers use TLS 1.3 with X25519MLKEM768 as the sole key
exchange group. HTTPS trackers and TLS terminators used by LT clients must
support this group. SSH offers mlkem768x25519-sha256 as its sole real KEX and
offers only ChaCha20-Poly1305 or AES-256-GCM ciphers.

The data-plane AEADs are unchanged. X25519 remains the classical component of
the hybrid exchange. Authentication keys, certificate signatures, and
password authentication are still classical. The initial IK message precedes
the KEM exchange; the hybrid confidentiality guarantee applies after the
KEM secret enters the handshake state. This is a key-exchange migration,
not a post-quantum signature migration.

QUIC deployments with a decoy socket should use the authenticated routing CID
derived from the admission secret (or network secret). Hybrid ClientHello
messages exceed a typical Initial datagram, so the existing one-datagram SNI
classifier cannot reliably route markerless hybrid clients. Do not use
markerless SNI-only routing for this migration. Fragmented Initial SNI
reassembly is outside this change.
