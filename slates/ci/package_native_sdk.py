"""Build product-specific release archives from one qualified Slate graph per profile."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

import setup_native_ci as setup


def products(rid):
    client = ["flowie_protocol", "flowie_client"]
    if rid in setup.settings.ANDROID_ABIS:
        return {"client": client}
    client.append("flowie_mqtt_publish")
    if rid.startswith("windows-"):
        client.append("flowie_mqtt_workbench")
    return {"client": client,
            "server": ["flowie_protocol", "flowie", "flowie_server", "flowie-control",
                       "flowie-control-data"]}


def dependencies(product, versions):
    # Desktop jobs restore TurboDB to build the broker, but the client never links it.
    return {k: v for k, v in versions.items()
            if product != "client" or k != setup.settings.VERSIONS["turbodb"]}


def check_machine(path, profile):
    arm64 = profile.endswith("-arm64")
    with path.open("rb") as binary:
        header = binary.read(64)
        if profile.startswith("windows-"):
            if len(header) != 64 or header[:2] != b"MZ":
                raise ValueError(f"Invalid Windows PE header: {path}")
            binary.seek(struct.unpack_from("<I", header, 60)[0])
            expected = b"PE\0\0" + struct.pack("<H", 0xAA64 if arm64 else 0x8664)
            valid = binary.read(6) == expected
        elif profile.startswith("macos-"):
            valid = header[:8] == struct.pack("<II", 0xFEEDFACF, 0x0100000C)
        else:
            valid = (len(header) >= 20 and header[:6] == b"\x7fELF\x02\x01"
                     and struct.unpack_from("<H", header, 18)[0] == (183 if arm64 else 62))
    if not valid:
        raise ValueError(f"Architecture differs from {profile}: {path}")


def library(profile, target):
    if profile.startswith("windows-"):
        return "bin/" + ("lib" if "-llvm-mingw-" in profile else "") + target + ".dll"
    return "lib/lib" + target + (".dylib" if profile.startswith("macos-") else ".so")


def check_stage(stage, profile, version, product, values):
    rid, _ = setup.settings.SDK_PROFILES[profile]
    setup.check_installed_packages(stage, rid, version, product=product)
    windows = rid.startswith("windows-")
    suffix = ".exe" if windows else ""
    targets = products(rid)[product]
    # flowie's private client adapter still requires the client shared library at runtime.
    check_machine(stage / library(profile, "flowie_client"), profile)
    required = ["include/mqtt_protocol.h", "share/licenses/Flowie/LICENSE",
                "share/licenses/Flowie/NOTICE", "share/licenses/Flowie/THIRD_PARTY_NOTICES.md"]
    if product == "client":
        required.append("include/mqtt_client.h")
        forbidden = ["include/flowie.h", library(profile, "flowie"), "share/turboflow/flowie/control",
                     "share/control/dashboard-resources", "include/flowie-deps/turbodb",
                     "share/licenses/TurboDB"]
    else:
        check_machine(stage / library(profile, "flowie"), profile)
        required.extend(["include/flowie.h", "share/licenses/TurboDB/LICENSE",
                         "share/control/dashboard-resources/templates/dashboard.html",
                         "share/control/dashboard-resources/assets/control.js"])
        required.extend(f"share/turboflow/flowie/control/flowie-control-{schema}.{db}.sql"
                        for schema in ("data", "store") for db in ("sqlite", "postgresql"))
        forbidden = ["include/mqtt_client.h"]
    for name in ("flowie_mqtt_publish", "flowie_mqtt_workbench", "flowie_server",
                 "flowie-control", "flowie-control-data"):
        executable = "bin/" + name + suffix
        if name in targets:
            check_machine(stage / executable, profile)
        else:
            forbidden.append(executable)
    for name in required:
        if not (stage / name).is_file():
            raise ValueError(f"Missing {product} SDK file: {name}")
    for name in forbidden:
        if (stage / name).exists():
            raise ValueError(f"Unexpected {product} SDK file: {name}")
    if rid in setup.settings.ANDROID_ABIS:
        readelf = Path(values["ANDROID_NDK_TOOLCHAIN_DIR"]) / "bin/llvm-readelf"
        for path in stage.rglob("*.so"):
            headers = setup.run(readelf, "--program-headers", "--wide", path)
            loads = [line.split() for line in headers.splitlines() if line.lstrip().startswith("LOAD ")]
            if not loads or any(int(fields[-1], 16) < 16384 for fields in loads):
                raise ValueError(f"Android ELF requires 16 KiB LOAD alignment: {path}")


def write_json(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(data, out, indent=2)
        out.write("\n")


def filename(product, version, profile):
    return f"flowie-{product}-{version}-{profile}.tar"


def package(profile, version, source):
    rid, _ = setup.settings.SDK_PROFILES[profile]
    build = Path("build") / profile
    values = json.loads(Path("build/native-sdk-environment.json").read_text(encoding="utf-8"))
    versions = setup.release_versions(rid, values)
    dist = Path("dist")
    dist.mkdir()
    for product, targets in products(rid).items():
        stage = build / ("stage-" + product)
        stage.mkdir()
        subprocess.run(["slate", "install", "--preset", profile, "--build-dir", str(build),
                        "--components", "runtime,dev", "--prefix", str(stage),
                        "--targets", *targets], check=True)
        check_stage(stage, profile, version, product, values)
        archive = dist / filename(product, version, profile)
        subprocess.run(["slate", "fs", "pack", "-C", str(stage), str(archive),
                        *(entry.name for entry in sorted(stage.iterdir()))], check=True)
        write_json(archive.with_suffix(".json"), {
            "product": product, "profile": profile, "file": archive.name,
            "sizeBytes": archive.stat().st_size,
            "sha256": setup.run("slate", "fs", "sha256", archive).split()[0],
            "source": source, "native_tests": rid not in setup.settings.ANDROID_ABIS,
            "dependencies": dependencies(product, versions)})


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def collect(dist, version, source, run_id, matrix):
    expected = {}
    for row in matrix["include"]:
        for product in products(row["rid"]):
            name = filename(product, version, row["profile"])
            expected[name] = (product, row)
    files = set(expected) | {Path(name).with_suffix(".json").name for name in expected}
    if {path.name for path in dist.iterdir()} != files:
        raise ValueError("Incomplete or unexpected product archives")
    grouped = {"client": [], "server": []}
    for name, (product, row) in sorted(expected.items()):
        archive = dist / name
        sdk = json.loads(archive.with_suffix(".json").read_text(encoding="utf-8"))
        if (sdk["product"] != product or sdk["file"] != name or sdk["profile"] != row["profile"]
                or sdk["native_tests"] is not row["native"] or sdk["source"] != source
                or sdk["dependencies"] != dependencies(product, row["dependencies"])
                or sdk["sizeBytes"] != archive.stat().st_size or sdk["sha256"] != digest(archive)):
            raise ValueError("Inconsistent SDK archive: " + name)
        grouped[product].append(sdk)
    for product, sdks in grouped.items():
        folder = dist / product
        folder.mkdir()
        manifest = folder / f"flowie-{product}-{version}-manifest.json"
        write_json(manifest, {"schema": 1, "name": "Flowie", "product": product, "version": version,
                              "commit": source, "producer_run": run_id, "sdks": sdks})
        with (folder / "SHA256SUMS").open("x", encoding="utf-8", newline="\n") as checksums:
            for sdk in sdks:
                name = sdk["file"]
                (dist / name).rename(folder / name)
                checksums.write(sdk["sha256"] + "  " + name + "\n")
            checksums.write(digest(manifest) + "  " + manifest.name + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--source", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--profile", choices=setup.CI_PROFILES)
    mode.add_argument("--collect", metavar="RUN_ID")
    args = parser.parse_args()
    if setup.run("git", "rev-parse", "HEAD") != args.source:
        raise ValueError("Archive source differs from the requested revision")
    if json.loads(Path("slate.json").read_text(encoding="utf-8"))["version"] != args.version:
        raise ValueError("Archive version differs from slate.json")
    if args.profile:
        package(args.profile, args.version, args.source)
    else:
        collect(Path("dist"), args.version, args.source, args.collect, setup.ci_matrix())
