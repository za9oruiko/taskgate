"""Downloads the exact server versions the tests use, checks their hashes and caches them."""

import hashlib
import os
import platform
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path

CACHE = Path(os.environ.get("TASKGATE_CACHE", Path.home() / ".cache/taskgate"))
SYSTEM = f"{platform.system().lower()}-{platform.machine().lower()}"
OPA = "https://github.com/open-policy-agent/opa/releases/download/v1.23.3"
GITEA = "https://github.com/go-gitea/gitea/releases/download/v28.5.0/gitea-28.5.0"
JRE = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre"
KEYCLOAK = (
    "https://github.com/keycloak/keycloak/releases/download/26.8.4/keycloak-26.8.4.tar.gz",
    "2668ac3b86df262d3ee1356ab90610606d2648ef7f0cce7b718d62be52e9f9cd",
)
FILES = {
    "darwin-arm64": {
        "opa": (
            f"{OPA}/opa_darwin_arm64_static",
            "25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1",
        ),
        "gitea": (
            f"{GITEA}-darwin-arm64",
            "7f69e4c66e1450a52f9016cd37dc83b2f86ad1e683c79bb560912862f17d217d",
        ),
        "jre": (
            f"{JRE}_aarch64_mac_hotspot_21.0.13.1_2.tar.gz",
            "848feb1906c7de79de4f8391636042193fbd46eff86e26299506c4656f62c260",
        ),
        "keycloak": KEYCLOAK,
    },
    "linux-x86_64": {
        "opa": (
            f"{OPA}/opa_linux_amd64_static",
            "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c",
        ),
        "gitea": (f"{GITEA}-linux-amd64", "0f42727ad4b1ead8183b4dc73e6c5163a8c95ecb4317e766e6548cd81dc2c78b"),
        "jre": (
            f"{JRE}_x64_linux_hotspot_21.0.13.1_2.tar.gz",
            "18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0",
        ),
        "keycloak": KEYCLOAK,
    },
}


def fetch(name: str) -> Path:
    """Path of the program, or of the unpacked folder."""
    if SYSTEM not in FILES:
        raise SystemExit(f"No test servers for {SYSTEM}. Use Docker Compose instead.")
    url, expected = FILES[SYSTEM][name]
    target = CACHE / f"{name}-{expected[:12]}"
    if target.exists():
        return target
    CACHE.mkdir(parents=True, exist_ok=True)
    part = CACHE / f"{name}.{os.getpid()}.part"
    with urllib.request.urlopen(url, timeout=60) as source, part.open("wb") as file:
        shutil.copyfileobj(source, file)
    if hashlib.sha256(part.read_bytes()).hexdigest() != expected:
        part.unlink()
        raise SystemExit(f"{url} does not have the expected content")
    if url.endswith(".tar.gz"):
        folder = CACHE / f"{name}.{os.getpid()}.dir"
        with tarfile.open(part) as archive:
            archive.extractall(folder, filter="tar")
        part.unlink()
        next(folder.iterdir()).rename(target)
        folder.rmdir()
        if name == "keycloak":
            # Building once here makes every later start faster.
            subprocess.run([target / "bin/kc.sh", "build", "--db=dev-mem", "--health-enabled=true"], check=True,
                           env=os.environ | {"JAVA_HOME": str(java_home())}, stdout=subprocess.DEVNULL)  # fmt: skip
    else:
        part.chmod(0o755)
        part.rename(target)
    return target


def java_home() -> Path:
    folder = fetch("jre")
    return folder / "Contents/Home" if (folder / "Contents").exists() else folder
