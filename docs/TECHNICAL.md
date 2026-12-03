# Technical notes

The original Python and Kotlin protocol modules are retained from the Phase 1–7 development packages. Public packaging changes: a separate desktop profile name, a separate Android application ID, a layout setter correction, a round launcher icon, a recreated Gradle scaffold, and a consolidated desktop dependency list. The original installed application and original state are not modified. Local edits made after the source packages were distributed are not available here.

## Security model

Separate signing and agreement keys are generated on P-256. ECDH with a fresh sender ephemeral key and the recipient's agreement key establishes the shared secret. HKDF-SHA256 derives the AES-256 key. AES-GCM binds the authenticated header to ciphertext. ECDSA authenticates signed records, and SHA-256 identifies evidence and links records. The Android private keys stay in Android Keystore; desktop private keys are protected at rest by passphrase-derived encryption (Scrypt + AES-GCM).

A package digest checks reconstruction, not sender authenticity. The recipient must verify the pinned sender and recipient binding, AEAD and signed evidence metadata, chain and content before accepting. The signed receipt links an acceptance to its offer and session. SQLite uniqueness checks reject repeated acceptance. An independent verifier can validate supplied evidence and signed custody proofs using pinned public identities without private keys.

The AGF1 file framing contract is described in `protocol/AGF1.md`. Later source modules implement AGF1 evidence transmission, separate receipt frames and AGH1 forwarding frames. The exact implementation is authoritative when older protocol notes describe functionality as future work. Local custody chains cannot enforce exclusive possession, trusted time, or globally unique custody branches. Detecting truncation requires independently retained checkpoints.

## Test coverage

Python tests include cryptographic round trips, wrong recipient and forged signatures, key persistence, frame loss/duplicate/corruption, receipt validation and replay, independent evidence verification and multi-hop forwarding. The standalone `demo.py` uses synthetic data and temporary state. It does not use a physical camera. The original academic prototype was demonstrated on two physical devices with two handovers. The public Android debug APK compiled successfully using Gradle 8.9. Physical-device retesting is pending.

## External documentation

- [Android Keystore](https://developer.android.com/privacy-and-security/keystore)
- [CameraX](https://developer.android.com/media/camera/camerax)
- [ML Kit barcode scanning](https://developers.google.com/ml-kit/vision/barcode-scanning/android)
- [Python cryptography](https://cryptography.io/)
- [NIST SP 800-38D — GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [Android Gradle Plugin 8.7 release notes](https://developer.android.com/build/releases/agp-8-7-0-release-notes)
