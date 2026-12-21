import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import package_native_sdk as release


class ProductInstallTests(unittest.TestCase):
    def test_product_roots_match_the_platform(self):
        for row in release.setup.ci_matrix()["include"]:
            with self.subTest(profile=row["profile"]):
                products = release.products(row["rid"])
                self.assertEqual(set(products), {"client", "server"} if row["native"] else {"client"})
                client = {"flowie_client", "flowie_protocol"}
                if row["native"]:
                    client.add("flowie_mqtt_publish")
                    self.assertEqual(set(products["server"]), {
                        "flowie", "flowie_protocol", "flowie_server", "flowie-control", "flowie-control-data"})
                if row["rid"].startswith("windows-"):
                    client.add("flowie_mqtt_workbench")
                self.assertEqual(set(products["client"]), client)
                self.assertNotIn("TURBODB_VERSION", release.dependencies("client", row["dependencies"]))

    def test_desktop_packages_do_not_export_each_others_sdk(self):
        with tempfile.TemporaryDirectory() as root:
            stage = Path(root)
            for product, target in (("client", "flowie_client"), ("server", "flowie")):
                for name in ("flowie_protocol", target):
                    directory = stage / "share/slate" / name
                    directory.mkdir(parents=True, exist_ok=True)
                    (directory / "pkg.json").write_text(json.dumps({"name": name, "version": "1.0.0"}))
                release.setup.check_installed_packages(stage, "linux-x64", "1.0.0", product=product)
                with self.assertRaisesRegex(ValueError, "Unexpected Slate exports"):
                    release.setup.check_installed_packages(
                        stage, "linux-x64", "1.0.0", product="server" if product == "client" else "client")
                (stage / "share/slate" / target / "pkg.json").unlink()
            with self.assertRaisesRegex(ValueError, "Android has no server"):
                release.setup.check_installed_packages(stage, "android-x86_64", "1.0.0", product="server")

    def test_client_rejects_server_executable_even_without_server_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            stage = Path(root)
            for item in ("include/mqtt_protocol.h", "include/mqtt_client.h", "bin/flowie_server",
                         "share/licenses/Flowie/LICENSE", "share/licenses/Flowie/NOTICE",
                         "share/licenses/Flowie/THIRD_PARTY_NOTICES.md"):
                path = stage / item
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            with patch.object(release.setup, "check_installed_packages"), patch.object(release, "check_machine"):
                with self.assertRaisesRegex(ValueError, "Unexpected client SDK file: bin/flowie_server"):
                    release.check_stage(stage, "linux-clang-x64", "1.0.0", "client", {})

    def test_server_requires_client_runtime_and_control_resources(self):
        with tempfile.TemporaryDirectory() as root:
            stage = Path(root)
            for item in ("include/mqtt_protocol.h", "include/flowie.h", "share/licenses/TurboDB/LICENSE",
                         "share/licenses/Flowie/LICENSE", "share/licenses/Flowie/NOTICE",
                         "share/licenses/Flowie/THIRD_PARTY_NOTICES.md"):
                path = stage / item
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            with patch.object(release.setup, "check_installed_packages"):
                with self.assertRaisesRegex(FileNotFoundError, "libflowie_client.so"):
                    release.check_stage(stage, "linux-clang-x64", "1.0.0", "server", {})
                with patch.object(release, "check_machine"):
                    with self.assertRaisesRegex(ValueError, "Missing server SDK file: .*dashboard.html"):
                        release.check_stage(stage, "linux-clang-x64", "1.0.0", "server", {})


class ProductReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dist = Path(temporary.name)
        self.matrix = release.setup.ci_matrix()
        self.version = "1.2.3"
        self.commit = "a" * 40
        for row in self.matrix["include"]:
            for product in (["client", "server"] if row["native"] else ["client"]):
                name = f"flowie-{product}-{self.version}-{row['profile']}.tar"
                archive = self.dist / name
                archive.write_bytes(name.encode())
                deps = row["dependencies"].copy()
                if product == "client":
                    deps.pop("TURBODB_VERSION", None)
                release.write_json(archive.with_suffix(".json"), {
                    "file": name, "product": product, "profile": row["profile"],
                    "native_tests": row["native"], "source": self.commit, "dependencies": deps,
                    "sizeBytes": archive.stat().st_size, "sha256": release.digest(archive)})

    def collect(self):
        release.collect(self.dist, self.version, self.commit, "123", self.matrix)

    def test_complete_release_has_independent_manifests_and_checksums(self):
        self.collect()
        for product, count in (("client", 11), ("server", 9)):
            folder = self.dist / product
            manifest = folder / f"flowie-{product}-1.2.3-manifest.json"
            record = json.loads(manifest.read_text())
            self.assertEqual(record["product"], product)
            self.assertEqual(record["commit"], self.commit)
            self.assertEqual(len(record["sdks"]), count)
            names = {sdk["file"] for sdk in record["sdks"]}
            self.assertEqual(names, {f.name for f in folder.glob("*.tar")})
            self.assertTrue(all(name.startswith(f"flowie-{product}-1.2.3-") for name in names))
            lines = (folder / "SHA256SUMS").read_text().splitlines()
            names.add(manifest.name)
            self.assertCountEqual(lines, [release.digest(folder / name) + "  " + name for name in names])

    def test_missing_server_archive_and_stray_android_server_fail(self):
        path = self.dist / "flowie-server-1.2.3-linux-gcc-x64.tar"
        path.rename(self.dist / "flowie-server-1.2.3-android-x64.tar")
        with self.assertRaisesRegex(ValueError, "Incomplete or unexpected"):
            self.collect()

    def test_inconsistent_metadata_never_produces_a_manifest(self):
        path = self.dist / "flowie-server-1.2.3-linux-gcc-x64.json"
        original = json.loads(path.read_text())
        for key, value in (("product", "client"), ("profile", "linux-gcc-arm64"),
                           ("file", "wrong.tar"), ("native_tests", False), ("dependencies", {}),
                           ("source", "b" * 40), ("sizeBytes", 1), ("sha256", "0" * 64)):
            with self.subTest(key=key):
                path.write_text(json.dumps({**original, key: value}))
                with self.assertRaisesRegex(ValueError, "Inconsistent SDK"):
                    self.collect()
                self.assertFalse((self.dist / "client").exists())

    def test_archive_content_is_rehashed_before_publication(self):
        archive = self.dist / "flowie-client-1.2.3-android-x64.tar"
        archive.write_bytes(b"x" * archive.stat().st_size)
        with self.assertRaisesRegex(ValueError, "Inconsistent SDK"):
            self.collect()
