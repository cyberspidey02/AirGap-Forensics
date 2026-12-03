# Evidence handover demonstration

Run from `desktop/` using PowerShell. Use only synthetic data and the new public-copy profile. Complete the pairing and physical transfer in the README first.

## Generate a fresh file in a private, ignored folder

```powershell
New-Item -ItemType Directory -Force .\evidence | Out-Null
$case = "DEMO-" + (Get-Date -Format "yyyyMMdd-HHmmss")
$file = ".\evidence\$case.txt"
"Synthetic evidence: $case" | Set-Content -Encoding UTF8 $file
Get-FileHash $file -Algorithm SHA256
.\.venv\Scripts\python.exe desktop_app.py
```

Select the new file and case, send through QR, decrypt on mobile and verify the returned signed receipt. Record the full session ID and custody head from the verified transfer. Export the desktop and mobile public bundles into `desktop/evidence/` as `desktop-public.json` and `mobile-public.json`. Use only independently confirmed identities.

## Export and verify the first handover

Close the desktop sender after receipt verification. Use the same PowerShell session.

```powershell
$session = Read-Host "Verified session ID"
.\.venv\Scripts\python.exe forensic_verifier.py export --session $session --evidence $file --trust .\evidence\desktop-public.json .\evidence\mobile-public.json --proof .\evidence\custody-proof.json
.\.venv\Scripts\python.exe forensic_verifier.py verify --evidence $file --trust .\evidence\desktop-public.json .\evidence\mobile-public.json --proof .\evidence\custody-proof.json
```

This verifies the signed passport and custody records against the selected bytes. For a separately recovered phone export, provide its path instead of `$file`. A trusted final checkpoint can be supplied as `--expected-head` when independently retained.

## Tamper detection

```powershell
Copy-Item $file .\evidence\tampered.txt
Add-Content .\evidence\tampered.txt "Synthetic modification"
.\.venv\Scripts\python.exe forensic_verifier.py verify --evidence .\evidence\tampered.txt --trust .\evidence\desktop-public.json .\evidence\mobile-public.json --proof .\evidence\custody-proof.json
```

Expected: evidence content mismatch. Do not alter original evidence.

## Second handover

On mobile select **Forward accepted evidence**, the same case and trusted desktop recipient, then **Show optical QR**. On desktop, use the independently retained first custody head:

```powershell
$head = Read-Host "First verified custody head"
.\.venv\Scripts\python.exe custody_receiver.py --camera --expected-previous $head --output "custody-results\$case"
```

Scan the phone screen. The receiver exports `received-evidence.bin`, `custody-proof.json`, `signed-receipt.json`, and `verification-report.json` within the session-specific folder. Compare SHA-256 and run `forensic_verifier.py verify` with the new proof and original independently trusted public bundles. Two physical devices demonstrate two handovers, not three separate devices. The final second-hop receipt is retained on desktop; returning that final receipt to Android is not implemented.
