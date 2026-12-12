"""Install the pinned Slate release for the runner; print its bin directory."""
import hashlib
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

os_name = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}[platform.system()]
arch = {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}[
    platform.machine().lower()]
suffix = ".zip" if os_name == "windows" else ".tar.gz"
checksums = Path(__file__).with_name("slate.sha256").read_text().splitlines()
(digest, filename), = [line.split() for line in checksums
                       if line.endswith(f"-{os_name}-{arch}{suffix}")]
version = filename.split("-")[1]
prefix = Path(sys.argv[1]).resolve()
prefix.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as temporary:
    archive = Path(temporary) / filename
    url = f"https://github.com/qigao/slates-build/releases/download/v{version}/{filename}"
    subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                    "--output", str(archive), url], check=True)
    with archive.open("rb") as stream:
        sha = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    if sha.hexdigest() != digest:
        sys.exit("Slate release digest mismatch: " + filename)
    subprocess.run(["tar", "xf", str(archive), "-C", str(prefix)], check=True)
print(prefix / filename.removesuffix(suffix) / "bin")
