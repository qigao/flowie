"""Offline tests for the sole SDK configuration file and non-secret root updates."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name('restore-native-sdks.py')
SPEC = importlib.util.spec_from_file_location('restore_native_sdks', SCRIPT)
restore = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(restore)


class EnvironmentFileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'sdk.env'

    def write(self, content):
        self.path.write_text(content, encoding='utf-8-sig')

    def test_reissued_assets_use_distinct_archive_and_installation_paths(self):
        original = {'digest': 'sha256:' + '1' * 64}
        reissue = {'digest': 'sha256:' + '2' * 64}
        root = self.path.parent
        name = 'turbodb-0.1.18-windows-llvm-mingw-x64'
        for directory, key in ((root / 'archives', name + '.tar'), (root, name)):
            with self.subTest(key=key):
                first = restore.release_cache_path(directory, key, original)
                second = restore.release_cache_path(directory, key, reissue)
                self.assertNotEqual(first, second)
                self.assertNotEqual(second, directory / key)
                self.assertEqual(second, restore.release_cache_path(directory, key, dict(reissue)))
                self.assertTrue(second.name.endswith(key))

    def test_repository_example_supplies_every_required_release(self):
        environment = {}
        selected = restore.load_environment_file(
            SCRIPT.parents[2] / '.env.example', environment)
        self.assertTrue(set(restore.VERSIONS.values()) <= selected.keys())
        with patch.dict(os.environ, environment, clear=True):
            for key in restore.VERSIONS.values():
                self.assertEqual(restore.version(key), selected[key])

    def test_shared_installations_are_selected_by_the_environment_file(self):
        self.write('VCPKG_INSTALLED_DIR=C:/shared/vcpkg_installed\n'
                   'RE2C_ROOT=C:/shared/re2c\nLEMON_ROOT=C:/shared/lemon\n')
        selected = restore.load_environment_file(self.path, {})
        self.assertEqual(selected, {
            'VCPKG_INSTALLED_DIR': 'C:/shared/vcpkg_installed',
            'RE2C_ROOT': 'C:/shared/re2c', 'LEMON_ROOT': 'C:/shared/lemon'})

    def test_file_selects_build_settings_and_preserves_parent_credentials(self):
        self.write('SALTS_BASE_VERSION=0.1.8\nLLVM_MINGW_ROOT=C:/example\n'
                   'VCPKG_TARGET_TRIPLET=x64-linux\nGITHUB_TOKEN=file-secret\n')
        environment = {'SALTS_BASE_VERSION': '0.1.9', 'LLVM_MINGW_ROOT': 'C:/actual',
                       'GITHUB_TOKEN': 'parent-secret'}
        selected = restore.load_environment_file(self.path, environment)
        self.assertEqual(selected['SALTS_BASE_VERSION'], '0.1.8')
        self.assertEqual(selected['LLVM_MINGW_ROOT'], 'C:/example')
        self.assertEqual(selected['VCPKG_TARGET_TRIPLET'], 'x64-linux')
        self.assertEqual(environment['GITHUB_TOKEN'], 'parent-secret')
        self.assertNotIn('GITHUB_TOKEN', selected)

    def test_android_receipt_omits_server_roots_from_a_previous_native_restore(self):
        self.write('TURBODB_VERSION=0.1.14\nTURBODB_ROOT=C:/db\n'
                   'SALTS_IDLC_ROOT=C:/host\nSALTS_IDLC_BASE_ROOT=C:/host-base\n')
        configured = restore.load_environment_file(self.path, {})
        (self.path.parent / 'build').mkdir()
        with redirect_stdout(io.StringIO()):
            restore.write_restore_result(self.path, configured, {
                'ANDROID_ABI': 'arm64-v8a', 'RE2C_ROOT': 'C:/re2c', 'LEMON_ROOT': 'C:/lemon'})
        receipt = json.loads((self.path.parent / 'build/native-sdk-environment.json').read_text())
        self.assertTrue(configured.keys().isdisjoint(receipt))
        self.assertEqual(receipt['FLOWIE_RE2C_ROOT'], 'C:/re2c')
        self.assertEqual(receipt['LEMON_ROOT'], 'C:/lemon')
        self.assertIn('TURBODB_ROOT=C:/db', self.path.read_text())

    def test_host_rid_comes_from_slate(self):
        with patch.object(restore, 'run', return_value='windows-arm64') as run:
            self.assertEqual(restore.host_rid(), 'windows-arm64')
        run.assert_called_once_with('slate', 'host', '--rid')

    def test_command_output_uses_utf8_for_release_metadata(self):
        output = restore.run(sys.executable, '-c',
                             "import sys; sys.stdout.buffer.write(bytes.fromhex('e58f91e5b883'))")
        self.assertEqual(output, '发布')

    def test_unknown_fields_do_not_enter_environment_or_output(self):
        self.write('GITHUB_TOKEN=file-secret\nUNRELATED_SETTING=value\n')
        environment = {}
        self.assertEqual(restore.load_environment_file(self.path, environment), {})
        self.assertEqual(environment, {})

    def test_quoted_paths_and_cache_values_remain_literal(self):
        self.write('# Defaults\n\n LLVM_MINGW_ROOT = "C:/compiler path"\n'
                   "VCPKG_BINARY_SOURCES='clear;files,$(ignored)#cache,read'\n")
        selected = restore.load_environment_file(self.path, {})
        self.assertEqual(selected['LLVM_MINGW_ROOT'], 'C:/compiler path')
        self.assertEqual(selected['VCPKG_BINARY_SOURCES'],
                         'clear;files,$(ignored)#cache,read')

    def test_invalid_files_leave_environment_unchanged(self):
        for invalid in ('missing separator', 'SALTS_BASE_VERSION="0.1.8',
                        'SALTS_BASE_VERSION=0.1.9'):
            with self.subTest(invalid=invalid):
                self.write('SALTS_BASE_VERSION=0.1.8\n' + invalid + '\n')
                environment = {'LLVM_MINGW_ROOT': 'C:/actual'}
                with self.assertRaises(ValueError):
                    restore.load_environment_file(self.path, environment)
                self.assertEqual(environment, {'LLVM_MINGW_ROOT': 'C:/actual'})

    def test_missing_selected_file_fails_without_changing_environment(self):
        environment = {}
        with self.assertRaises(FileNotFoundError):
            restore.load_environment_file(self.path, environment)
        self.assertEqual(environment, {})

    def test_main_loads_repository_env_before_dependency_validation(self):
        self.write(''.join(f'{key}=0.1.0\n' for key in restore.VERSIONS.values())
                   + 'VCPKG_CACHE_REPOSITORY_ROOT=C:/selected\n'
                   + 'VCPKG_TARGET_TRIPLET=x64-windows\n')
        loader = restore.load_environment_file
        with patch.dict(os.environ, {}, clear=True), patch.object(
                restore, 'load_environment_file',
                side_effect=lambda path, environment: loader(self.path, environment)) as load, patch.object(
                sys, 'argv', [str(SCRIPT), '--rid', 'windows-x64']), patch.object(
                restore, 'run', side_effect=RuntimeError('stop before network')) as run:
            with self.assertRaisesRegex(RuntimeError, 'stop before network'):
                restore.main()
            self.assertEqual(os.environ['CHTTP_VERSION'], '0.1.0')
            self.assertEqual(load.call_args.args[0], SCRIPT.parents[2] / '.env')
            self.assertEqual(run.call_args.args[0], 'git')

    def test_profile_mismatch_fails_before_querying_or_downloading_dependencies(self):
        self.write('VCPKG_TARGET_TRIPLET=qigao-x64-windows-llvm-mingw\n')
        loader = restore.load_environment_file
        with patch.dict(os.environ, {}, clear=True), patch.object(
                restore, 'load_environment_file',
                side_effect=lambda path, environment: loader(self.path, environment)), patch.object(
                sys, 'argv', [str(SCRIPT), '--rid', 'windows-x64',
                              '--profile', 'windows-msvc-x64']), patch.object(restore, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'VCPKG_TARGET_TRIPLET'):
                restore.main()
            run.assert_not_called()

    def test_restored_roots_preserve_credentials_comments_and_machine_settings(self):
        original = (b'# selected machine\r\nGITHUB_TOKEN=secret-value\r\n'
                    b'CHTTP_ROOT=C:/old\r\nMACHINE_SETTING="keep = literal"\r\n')
        self.path.write_bytes(original)
        restore.write_environment_file(self.path, {
            'CHTTP_ROOT': 'C:/shared/chttp-0.1.2', 'SALTS_CORE_ROOT': 'C:/shared/cnet'})
        updated = self.path.read_bytes()
        self.assertIn(b'GITHUB_TOKEN=secret-value\r\n', updated)
        self.assertIn(b'MACHINE_SETTING="keep = literal"\r\n', updated)
        self.assertIn(b'# selected machine\r\n', updated)
        self.assertEqual(updated.count(b'CHTTP_ROOT='), 1)
        selected = restore.load_environment_file(self.path, {})
        self.assertEqual(selected['SALTS_CORE_ROOT'], 'C:/shared/cnet')
        self.assertNotIn('GITHUB_TOKEN', selected)

    def test_slate_re2c_root_tracks_restored_re2c(self):
        self.write('RE2C_ROOT=C:/old/re2c\n')
        for root in ('C:/restored/re2c-1', 'C:/restored/re2c-2'):
            restore.write_environment_file(self.path, {'RE2C_ROOT': root})
            self.assertEqual(self.path.read_text().splitlines(), [
                f'RE2C_ROOT={root}', f'FLOWIE_RE2C_ROOT={root}'])

    def test_restore_receipt_excludes_cache_credentials_and_keeps_build_inputs(self):
        cache_line = (b"VCPKG_BINARY_SOURCES='clear;http,https://cache.invalid/{sha},read,"
                      b"Authorization: Bearer test-cache-token'\r\n")
        self.path.write_bytes(cache_line + b'GITHUB_TOKEN=test-github-token\r\n'
                              b'VCPKG_TARGET_TRIPLET="x64-linux"\r\n'
                              b'CHTTP_VERSION=0.2.3\r\nCHTTP_ROOT=C:/old/chttp\r\n'
                              b'VERBOSE_URL=https://user:test-unlisted-token@cache.invalid\r\n')
        output_path = self.path.parent / 'build/native-sdk-environment.json'
        output_path.parent.mkdir()
        configured = restore.load_environment_file(self.path, {})
        self.assertIn('test-cache-token', configured['VCPKG_BINARY_SOURCES'])
        restored = {'CHTTP_ROOT': 'C:/restored/chttp', 'RE2C_ROOT': 'C:/shared/re2c',
                    'VCPKG_INSTALLED_DIR': 'C:/restored/vcpkg_installed'}
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            restore.write_restore_result(self.path, configured, restored)

        expected = dict(restored, CHTTP_VERSION='0.2.3', VCPKG_TARGET_TRIPLET='x64-linux',
                        FLOWIE_RE2C_ROOT='C:/shared/re2c')
        self.assertEqual(json.loads(stdout.getvalue()), expected)
        self.assertEqual(json.loads(output_path.read_text(encoding='utf-8')), expected)
        saved = self.path.read_bytes()
        self.assertIn(cache_line, saved)
        self.assertIn(b'GITHUB_TOKEN=test-github-token\r\n', saved)
        self.assertIn(b'VCPKG_TARGET_TRIPLET="x64-linux"\r\n', saved)
        self.assertIn(b'CHTTP_ROOT=C:/restored/chttp\r\n', saved)
        self.assertIn(b'FLOWIE_RE2C_ROOT=C:/shared/re2c\n', saved)


class ProducerQualificationTests(unittest.TestCase):
    def test_shared_sdk_archive_must_match_each_consumer_even_after_reissue(self):
        restored = {'salts-base': '1' * 64, 'cmeta': '2' * 64,
                    'salts-utils': '3' * 64, 'salts-cnet': '4' * 64}
        http = {key: {'sha256': digest} for key, digest in
                zip(('base', 'cmeta', 'utils', 'cnet'), restored.values())}
        db = {'dependencies': [{'key': name.upper().replace('-', '_'), 'sha256': digest}
                               for name, digest in restored.items()]}
        for repo, sdk in (('chttp', http), ('turbodb', db)):
            restore.check_shared_sdk_digests(repo, sdk, restored)
            for name, digest in restored.items():
                reissued = {**restored, name: digest[:12] + '0' * 52}
                with self.subTest(repo=repo, name=name), self.assertRaisesRegex(ValueError, name):
                    restore.check_shared_sdk_digests(repo, sdk, reissued)
        for entries in (db['dependencies'][1:], db['dependencies'] + db['dependencies'][:1]):
            with self.assertRaisesRegex(ValueError, 'salts-base'):
                restore.check_shared_sdk_digests('turbodb', {'dependencies': entries}, restored)

    def test_cnet_cache_source_is_bound_to_the_selected_sdk_and_upstream_commit(self):
        source = 'a' * 40
        versions = {'salts-cnet': '0.1.30', 'salts-base': '0.1.17', 'vcpkg-cache': '0.1.9'}
        manifest = {'ci': {'runId': '42', 'runAttempt': '2'}, 'commit': 'built',
                    'base_version': '0.1.17', 'cache_source': source}
        sdk = {'source': 'built', 'version': '0.1.30', 'profile': 'linux-x64',
               'triplet': 'x64-linux', 'base_version': '0.1.17', 'cache_source': source}
        run_info = {'head_sha': 'built', 'conclusion': 'success', 'run_attempt': 2}

        def qualify(release, embedded, upstream=source, producer=run_info):
            responses = {
                'repos/qigao/salts-cnet/actions/runs/42/attempts/2': producer,
                f'repos/qigao/vcpkg-cache/git/commits/{source}': {'sha': upstream},
            }
            with patch.object(restore, 'run', lambda *args: json.dumps(responses[args[-1]])):
                restore.check_cnet_producer(release, {'profile': 'linux-x64', 'sdk_manifest': embedded},
                                            versions, 'x64-linux')

        qualify(manifest, sdk)
        for field, value in [('cache_source', 'b' * 40), ('source', 'other'),
                             ('triplet', 'arm64-linux'), ('profile', 'linux-arm64'),
                             ('base_version', '0.1.16'), ('version', '0.1.29')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                qualify(manifest, {**sdk, field: value})
        with self.assertRaises(ValueError):
            qualify(manifest, sdk, upstream='b' * 40)
        with self.assertRaises(ValueError):
            qualify(manifest, sdk, producer={**run_info, 'conclusion': 'failure'})
        legacy = dict(manifest, cache_version='0.1.9')
        del legacy['cache_source']
        with self.assertRaises(ValueError):
            qualify(legacy, sdk)
        versions['salts-cnet'] = '0.1.29'
        old_sdk = dict(sdk, version='0.1.29', cache_version='0.1.9')
        del old_sdk['cache_source']
        qualify(legacy, old_sdk)
        with self.assertRaises(ValueError):
            qualify(legacy, dict(old_sdk, cache_version='0.1.8'))

    def verify(self, run_sha='pr-head', built_tree='release-tree', tagged_tree='release-tree',
               tagged_sha='release-commit'):
        manifest = {'producer_run': 42, 'tag': 'v0.1.9', 'commit': 'release-commit',
                    'tree': 'release-tree'}
        record = {'checkout': 'merge', 'sdk_manifest': {'source': 'merge'}}
        responses = {
            'actions/runs/42': {'head_sha': run_sha, 'conclusion': 'success'},
            'git/commits/merge': {'sha': 'merge', 'parents': [{'sha': 'pr-head'}],
                                  'tree': {'sha': built_tree}},
            'commits/v0.1.9': {'sha': tagged_sha, 'commit': {'tree': {'sha': tagged_tree}}},
        }
        def api(_gh, _api, path):
            return json.dumps(responses[path.removeprefix('repos/qigao/turbodb/')])

        with patch.object(restore, 'run', api):
            restore.check_producer('turbodb', manifest, record)

    def test_pr_checkout_and_tag_may_share_the_tested_tree(self):
        self.verify()

    def test_different_trees_and_unrelated_ci_runs_are_rejected(self):
        for args in ({'built_tree': 'other'}, {'tagged_tree': 'other'},
                     {'tagged_sha': 'other'}, {'run_sha': 'unrelated'}):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, 'published source tree'):
                self.verify(**args)

    def test_rulesforge_sdk_requires_the_successful_release_tag_run(self):
        settings = restore.load_environment_file(SCRIPT.parents[2] / '.env.example', {})
        version = restore.version('RULESFORGE_LIVE_VERSION', settings)
        tag = 'v' + version
        manifest = {'schema': 1, 'version': version, 'profile': 'windows-llvm-mingw-x64',
                    'rid': 'windows-x64', 'native_tests': 'true', 'producer_run': '42',
                    'commit': 'release-commit'}
        tagged = {'sha': 'release-commit'}
        producer = {'conclusion': 'success', 'event': 'push', 'head_branch': tag,
                    'head_sha': 'release-commit', 'path': '.github/workflows/native-sdk-release.yml'}

        def qualify(tagged, producer):
            responses = {'commits/' + tag: tagged, 'actions/runs/42': producer}

            def api(_gh, _api, path):
                return json.dumps(responses[path.removeprefix('repos/qigao/RulesForge/')])

            with patch.object(restore, 'run', api):
                restore.check_rulesforge_producer(manifest, version,
                                                   'windows-llvm-mingw-x64', 'windows-x64')

        qualify(tagged, producer)
        for field, value in (('conclusion', 'failure'), ('event', 'pull_request'),
                             ('head_branch', 'main'), ('head_sha', 'other'),
                             ('path', '.github/workflows/native-nuget-release.yml')):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'RulesForge producer'):
                qualify(tagged, {**producer, field: value})
        with self.assertRaisesRegex(ValueError, 'RulesForge producer'):
            qualify({'sha': 'different-tag-commit'}, producer)


if __name__ == '__main__':
    unittest.main()
