<div align="center">
  <img src="desktop/airgap/assets/spider_app_icon.png" alt="AirGap Forensics emblem" width="120" />
  <h1>AirGap Forensics</h1>
  <p><strong>Secure offline optical evidence transfer &amp; forensic chain of custody</strong></p>
  <p>Windows · Android · Python · Kotlin · Digital Forensics</p>
</div>

## Overview

AirGap Forensics is a cross-platform cybersecurity research prototype developed as an M.Sc. Cyber Security minor project at National Forensic Sciences University, Goa. It transfers small, previously collected evidence files between authorized, trusted devices through animated QR codes. The payload is encrypted for its intended recipient, verified after reconstruction, and acknowledged with a digitally signed receipt. No internet, Wi-Fi, Bluetooth, USB connection or cloud API is required during the optical transfer itself.

The goal is to combine secure file transportation with independently verifiable evidence integrity and custody records. It is not a forensic extraction utility or a way to bypass an organization's isolation policy. Both endpoints must be provisioned and trusted before use, and optical transfer must be authorized.

## Features

- Persistent P-256 cryptographic identities and fingerprint-based peer registration.
- Recipient-bound AES-256-GCM encryption using ECDH and HKDF-SHA256.
- Signed evidence passports and ECDSA signatures for transfer offers and receipts.
- Animated QR frames with out-of-order collection, duplicate handling and missing-frame recovery by repetition.
- Offline Android decryption, signature verification and SHA-256 evidence integrity checking.
- Reverse optical acknowledgement through the laptop webcam.
- Persistent replay rejection and encrypted accepted-evidence history on Android.
- Evidence forwarding with linked custody handovers and standalone public-key forensic verification.
- Matching black-and-red desktop and mobile interfaces.

## Architecture

```mermaid
flowchart LR
    A[Original evidence] --> B[Windows sender]
    B --> C[Hash, sign and encrypt]
    C --> D[Animated QR frames]
    D --> E[Android camera]
    E --> F[Reassemble, decrypt and verify]
    F --> G[Verified evidence]
    F --> H[Signed receipt QR]
    H --> I[Desktop webcam and receipt verifier]
    I --> J[Persistent transfer journal]
    G --> K[Forward to trusted custodian]
    J --> L[Custody proof export]
    K --> L
    L --> M[Independent verifier]
```

The desktop uses the AGF1 evidence protocol, Android uses the matching Kotlin implementation, and the receipt and forwarding paths have separate bounded optical frame formats. See [protocol specification](protocol/AGF1.md) and [technical notes](docs/TECHNICAL.md).

## Technology stack

| Layer | Tools and techniques |
| --- | --- |
| Desktop | Python, Tkinter, cryptography, qrcode, OpenCV |
| Android | Kotlin, Android Keystore, CameraX, bundled ML Kit barcode scanning, ZXing |
| Cryptography | AES-256-GCM, SHA-256, ECDH P-256, ECDSA P-256, HKDF-SHA256, Scrypt |
| Storage | SQLite, Android private app storage, JSON records |
| Verification | Python unittest, independent CLI verifier, PowerShell SHA-256 |

## Getting started — Windows

Prerequisites: Windows, Python 3.11+ with Tkinter, Git (optional), and a webcam for reverse optical scanning. Initial dependency installation requires internet or an authorized offline package cache. No API key or cloud account is needed for the core application.

```powershell
cd desktop
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### Try the protocol without a phone

```powershell
.\.venv\Scripts\python.exe demo.py sample-evidence.txt
.\.venv\Scripts\python.exe desktop_app.py --demo
```

The first command runs real cryptography and simulated frame collection in one process. The second opens a temporary-identity UI demo. These are not physical-device tests; demo identities are not used for permanent mobile pairing.

### Set up a permanent desktop identity

```powershell
.\.venv\Scripts\python.exe identity_cli.py init "AirGap Desktop"
.\.venv\Scripts\python.exe desktop_app.py
```

Choose a new passphrase of at least 12 characters when prompted. Never place it in source code. Initialization is a one-time operation; subsequent launches only require the second command.

**Public-copy isolation:** This repository stores desktop state in `%LOCALAPPDATA%\AirGapForensics-GitHub` (or `~/.airgap-forensics-github` on non-Windows systems), separate from the original academic application's profile. Do not copy the old identity databases into this directory.

## Build the Android application

Open the `android/` directory in Android Studio. The public build scaffold uses JDK 17, Android SDK 35, Android Gradle Plugin 8.7.3, Kotlin 2.1.21, and Gradle 8.9. Minimum Android version: 12 (API 31).

Sync the project with Gradle 8.9 using Android Studio or an installed Gradle distribution. The verified Gradle 8.9 Wrapper is included. From `android/`, if Gradle 8.9 is installed and Android SDK is configured:

```powershell
# Gradle Wrapper is already included
.\gradlew.bat assembleDebug
```

Install the generated `app/build/outputs/apk/debug/app-debug.apk` only on an authorized test device. The application ID is `com.airgap.forensics.githubdemo`, different from the original `com.airgap.forensics` installation. It creates fresh keys and a separate app journal. The namespace remains unchanged for source compatibility.

The reconstructed Android application successfully compiled using Gradle 8.9. Physical-device retesting is pending. No APK is bundled. Initial wrapper execution requires access to the Gradle distribution server.

## Physical demonstration

1. Launch the permanent desktop application and the Android application. Allow the camera permission.
2. Export the phone's public identity JSON. Import and verify it on the desktop, comparing its full fingerprint. Display the desktop identity QR and scan it on the phone; independently verify the desktop fingerprint before trusting it. Public identity provisioning can use an authorized channel before isolation.
3. Choose the trusted phone, `sample-evidence.txt` and a fresh case identifier. Prepare encrypted transfer.
4. Disconnect network and USB connections if authorized. Select **Scan encrypted transfer frames** on mobile and start desktop playback (try 450 ms/frame).
5. After transport completion, choose **Decrypt & verify evidence**. Export the verified original if needed.
6. Open mobile receipt history, select the current case and show its receipt QR. Pause sender playback, select **Scan signed receipt QR** on desktop and scan it with the webcam.
7. Inspect the verified receipt and transfer history. Reuse the same accepted session to demonstrate replay rejection.

For the forwarding and independent verification commands, see [demo guide](docs/DEMO.md).

## Testing and results

| Check | Result |
| --- | --- |
| Reconstructed desktop regression suite | 56/56 passed |
| In-process protocol demo | Original bytes matched; replay rejected |
| Original academic prototype | Physical laptop/Android transfer, receipt authentication and two linked custody handovers demonstrated |
| Original benchmark | 1 KiB: 9 frames, passed; larger-file timings not recorded here |
| Android debug APK compilation | BUILD SUCCESSFUL |
| Physical-device retest | Pending |

The original academic assessment included physical-device validation and tampered-file rejection. This public snapshot was reconstructed from the development source packages and its Python tests were run again. These results are not an independent security certification or a performance guarantee.

## Repository layout

```text
AirGap-Forensics/
├── desktop/
│   ├── airgap/               # Cryptography, identities, optical frames, journals
│   ├── tests/                # 56 automated tests
│   ├── desktop_app.py        # Desktop sender and receipt scanner
│   ├── identity_cli.py       # Persistent identity setup
│   ├── custody_receiver.py   # Forwarded evidence receiver
│   ├── forensic_verifier.py  # Independent verifier
│   ├── demo.py               # Local protocol demonstration
│   └── requirements.txt
├── android/                  # Kotlin source and Gradle scaffold
├── protocol/                 # AGF1 wire contract
├── docs/                     # Demo, security and implementation notes
├── scripts/                  # Pre-publication safety check
├── .gitignore
└── README.md
```

## Limitations and future work

- Initial evidence limit: 128 KiB; reverse optical forwarding limit: 32 KiB of **encrypted package**, not original evidence.
- Optical throughput depends on camera, screen, lighting and frame size; not suitable for bulk acquisition.
- A signed chain supports integrity verification, but does not prevent globally conflicting branches, guarantee trusted timestamps, or establish legal admissibility. Independent checkpoints and independently trusted public keys are important.
- This prototype does not extract evidence, recover deleted files, or install itself on an arbitrary isolated system.
- Future work: portable sender, faster frame transport, trusted checkpoints/timestamps and broader interoperability testing.

## Security and privacy

This source-only copy intentionally excludes private keys, passphrases, real public identity exports, custody proofs, databases, evidence, screenshots of live cases, APK signing keys and local SDK settings. All test inputs are synthetic. See [SECURITY.md](SECURITY.md) and [publishing checklist](docs/PUBLISHING.md).

## Author

Abuzar Bilal Malik — M.Sc. Cyber Security, NFSU Goa.

Academic research prototype. No open-source license is selected in this snapshot; obtain the author's permission before reuse or redistribution beyond applicable rights.
