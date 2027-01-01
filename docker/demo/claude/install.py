"""Install the pinned Claude Code binary using Anthropic's published checksum."""
import hashlib
import hmac
import json
import sys
from pathlib import Path
from urllib.request import urlopen

VERSION = "2.1.348"
PLATFORM = {"amd64": "linux-x64", "arm64": "linux-arm64"}[sys.argv[1]]
RELEASE = f"https://downloads.claude.ai/claude-code-releases/{VERSION}"

with urlopen(f"{RELEASE}/manifest.json", timeout=60) as manifest:
    checksum = json.load(manifest)["platforms"][PLATFORM]["checksum"]

target = Path("/usr/local/bin/claude")
digest = hashlib.sha256()
with urlopen(f"{RELEASE}/{PLATFORM}/claude", timeout=60) as binary, target.open("xb") as out:
    while data := binary.read(1024 * 1024):
        digest.update(data)
        out.write(data)
if not hmac.compare_digest(digest.hexdigest(), checksum):
    raise SystemExit("Claude Code SHA-256 checksum mismatch")
target.chmod(0o755)
print(f"Verified Claude Code {VERSION} ({PLATFORM}): SHA-256 {checksum}")
