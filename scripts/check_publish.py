"""Check staged paths and common secret patterns before publishing. Not a full audit."""
from pathlib import Path
import re
import subprocess
import sys

# Only known source, documentation and shipped artwork are approved initially.
ROOT = Path(__file__).resolve().parents[1]
ALLOWED = re.compile(r"(?:README\.md|SECURITY\.md|\.gitignore|docs/[A-Z]+\.md|protocol/AGF1\.md|scripts/check_publish\.py|desktop/(?:[a-z_]+\.py|requirements(?:-phase[0-9a-z]+)?\.txt|sample-evidence\.txt|tests/test_[a-z_]+\.py|airgap/[a-z_]+\.py|airgap/assets/spider_(?:app_icon|header)\.png)|android/(?:settings\.gradle\.kts|build\.gradle\.kts|gradle\.properties|app/build\.gradle\.kts|app/src/main/AndroidManifest\.xml|app/src/main/java/com/airgap/forensics/[A-Za-z]+\.kt|app/src/main/res/(?:drawable(?:-v26)?/agf_spider_icon\.xml|values/agf_theme\.xml|drawable-nodpi/agf_(?:header_emblem|launcher_art|launcher_foreground)\.png))|android/gradle/wrapper/gradle-wrapper\.(?:jar|properties)|android/gradlew(?:\.bat)?)")
# Build the markers in pieces so the scanner doesn't match its own source.
PATTERNS = [
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    re.compile(rb"gh" + rb"[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(rb"github" + rb"_pat_[A-Za-z0-9_]{20,}"),
    re.compile(rb"AI" + rb"za[A-Za-z0-9_-]{30,}"),
    re.compile(rb"AK" + rb"IA[A-Z0-9]{16}"),
    re.compile(rb"https?://[^/\s:@]+:[^/\s@]+@"),
]

def main():
    names = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    names = [n for n in names if n]
    if not names:
        print("No tracked/staged files. Run git add . first.")
        return 1
    failures = []
    for name in names:
        if not ALLOWED.fullmatch(name):
            failures.append(f"Unexpected tracked path: {name}")
            continue
        if name.endswith((".png", ".jar")) or name == "scripts/check_publish.py":
            continue
        raw = subprocess.check_output(["git", "show", ":" + name], cwd=ROOT)
        if any(p.search(raw) for p in PATTERNS):
            failures.append(f"Possible credential in staged file: {name}")
    if failures:
        print("\n".join(failures))
        print("STOP: review the staged contents before pushing.")
        return 1
    print(f"PASS: {len(names)} staged/tracked paths match the source allowlist; no common secret signatures detected in checked text.")
    print("Manually review the staged diff and artwork. This is not a guarantee that secrets are absent.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
