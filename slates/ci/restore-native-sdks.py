"""Restore explicitly selected published SDKs before building with Slate."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.check_output(list(map(str, args)), encoding='utf-8').strip()


def version(name, environment=None):
    value = (os.environ if environment is None else environment)[name]
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?', value):
        raise ValueError(f'{name} must be an exact release version without v')
    return value


def host_rid():
    return run('slate', 'host', '--rid')


def required_versions(rid):
    if rid in ANDROID_ABIS:
        return {repo: key for repo, key in VERSIONS.items() if repo != 'turbodb'}
    return VERSIONS


def load_environment_file(path, environment):
    """Load the selected build settings from .env into the child environment."""
    values = {}
    for number, line in enumerate(Path(path).read_text(encoding='utf-8-sig').splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        name, separator, value = line.partition('=')
        if not separator:
            raise ValueError(f'{path}:{number}: expected KEY=VALUE')
        name = name.strip()
        if name not in ENVIRONMENT_FILE_FIELDS:
            continue
        if name in values:
            raise ValueError(f'{path}:{number}: duplicate field {name}')
        value = value.strip()
        if value.startswith(('"', "'")):
            if len(value) < 2 or value[-1] != value[0]:
                raise ValueError(f'{path}:{number}: unmatched quotes for {name}')
            value = value[1:-1]
        values[name] = value
    # Validate the whole file before updating the process environment.
    for name, value in values.items():
        environment[name] = value
    return {name: environment[name] for name in values}


def write_environment_file(path, values):
    """Commit restored non-secret roots without rewriting credentials or other settings."""
    path = Path(path)
    lines = path.read_bytes().decode('utf-8-sig').splitlines(keepends=True)
    remaining = dict(values)
    if 'RE2C_ROOT' in remaining:
        # Slate inherits the IDE's environment, which may select another project's re2c.
        remaining['FLOWIE_RE2C_ROOT'] = remaining['RE2C_ROOT']
    for index, line in enumerate(lines):
        name, separator, _ = line.partition('=')
        name = name.strip()
        if separator and name in remaining:
            ending = '\r\n' if line.endswith('\r\n') else '\n'
            lines[index] = f'{name}={remaining.pop(name)}{ending}'
    if lines and not lines[-1].endswith('\n'):
        lines[-1] += '\n'
    lines.extend(f'{name}={value}\n' for name, value in remaining.items())
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='',
                                         dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(''.join(lines))
        temporary.chmod(path.stat().st_mode)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_restore_result(environment_file, configured, restored):
    resolved = {**configured, **restored, 'FLOWIE_RE2C_ROOT': restored['RE2C_ROOT']}
    receipt = {key: value for key, value in resolved.items() if key in SDK_RECEIPT_FIELDS}
    if 'ANDROID_ABI' in restored:
        for key in ('TURBODB_VERSION', 'TURBODB_ROOT', 'SALTS_IDLC_ROOT', 'SALTS_IDLC_BASE_ROOT'):
            receipt.pop(key, None)
    output = environment_file.parent / 'build/native-sdk-environment.json'
    write_environment_file(environment_file, restored)
    output.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt))


def check_producer(repo, manifest, record):
    run_info = json.loads(run('gh', 'api',
        f'repos/qigao/{repo}/actions/runs/{manifest["producer_run"]}'))

    def commit(sha):
        return json.loads(run('gh', 'api', f'repos/qigao/{repo}/git/commits/{sha}'))

    # PR producers build the merge checkout. A tagged commit can have the
    # same Git tree without being the workflow's head or its merge commit.
    checkout = commit(record['checkout'])
    tagged = json.loads(run('gh', 'api', f'repos/qigao/{repo}/commits/{manifest["tag"]}'))
    heads = {checkout['sha'], *(parent['sha'] for parent in checkout['parents'])}
    if (run_info['conclusion'] != 'success' or run_info['head_sha'] not in heads
            or manifest['tree'] != checkout['tree']['sha']
            or manifest['commit'] != tagged['sha']
            or manifest['tree'] != tagged['commit']['tree']['sha']
            or record['sdk_manifest']['source'] != record['checkout']):
        raise ValueError(f'{repo} producer does not qualify the published source tree')


def check_cnet_producer(manifest, record, versions, triplet):
    ci = manifest['ci']
    run_info = json.loads(run('gh', 'api',
        f'repos/qigao/salts-cnet/actions/runs/{ci["runId"]}/attempts/{ci["runAttempt"]}'))
    sdk = record['sdk_manifest']
    if (run_info['conclusion'] != 'success' or run_info['head_sha'] != manifest['commit']
            or str(run_info['run_attempt']) != str(ci['runAttempt'])
            or sdk['source'] != manifest['commit'] or sdk['profile'] != record['profile']
            or sdk['triplet'] != triplet or sdk['version'] != versions['salts-cnet']
            or sdk['base_version'] != manifest['base_version']
            or manifest['base_version'] != versions['salts-base']):
        raise ValueError('SaltsCNet manifest does not qualify the selected SDK set')
    # The CNet producer records its own infrastructure checkout starting at 0.1.30.
    if tuple(map(int, versions['salts-cnet'].split('-')[0].split('.'))) >= (0, 1, 30):
        source = manifest.get('cache_source', '')
        if (not re.fullmatch(r'[0-9a-f]{40}', source) or sdk.get('cache_source') != source
                or json.loads(run('gh', 'api', f'repos/qigao/vcpkg-cache/git/commits/{source}'))['sha'] != source):
            raise ValueError('Invalid SaltsCNet vcpkg-cache source commit')
    elif (manifest.get('cache_version') != versions['vcpkg-cache']
          or sdk.get('cache_version') != versions['vcpkg-cache']):
        raise ValueError('SaltsCNet requires a different vcpkg-cache release')


def check_rulesforge_producer(manifest, version, profile, rid):
    if (manifest['schema'] != 1 or manifest['version'] != version
            or manifest['profile'] != profile or manifest['rid'] != rid
            or str(manifest['native_tests']).lower() != 'true'):
        raise ValueError('RulesForge manifest does not qualify the selected SDK')
    tag = 'v' + version
    tagged = json.loads(run('gh', 'api', f'repos/qigao/RulesForge/commits/{tag}'))
    producer = json.loads(run('gh', 'api',
        f'repos/qigao/RulesForge/actions/runs/{manifest["producer_run"]}'))
    if (producer['conclusion'] != 'success' or producer['event'] != 'push'
            or producer['path'] != '.github/workflows/native-sdk-release.yml'
            or producer['head_branch'] != tag or producer['head_sha'] != manifest['commit']
            or tagged['sha'] != manifest['commit']):
        raise ValueError('RulesForge producer does not qualify the selected SDK')


def release_cache_path(directory, name, item):
    # Reissued SDKs may retain the same tag and filename. The prefix isolates
    # cache entries. Archive and installation checks still use the full digest.
    digest = item['digest'].removeprefix('sha256:')
    return directory / f'{digest[:12]}-{name}'


def check_shared_sdk_digests(repo, sdk_manifest, restored_digests):
    # The same version may have been built against a different release archive.
    for dependency, http_key, db_key in (
            ('salts-base', 'base', 'SALTS_BASE'), ('cmeta', 'cmeta', 'CMETA'),
            ('salts-utils', 'utils', 'SALTS_UTILS'), ('salts-cnet', 'cnet', 'SALTS_CNET')):
        if repo == 'chttp':
            digests = [sdk_manifest[http_key]['sha256']]
        else:
            digests = [entry['sha256'] for entry in sdk_manifest['dependencies']
                       if entry['key'] == db_key]
        if digests != [restored_digests[dependency]]:
            raise ValueError(f'{repo} requires a matching {dependency} SDK archive SHA-256')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rid', required=True, choices=PROFILES)
    parser.add_argument('--profile', choices=SDK_PROFILES)
    parser.add_argument('--rulesforge-live-version')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    environment_file = root / '.env'
    file_environment = load_environment_file(environment_file, os.environ)
    profile = args.profile or PROFILES[args.rid][0]
    if SDK_PROFILES[profile][0] != args.rid:
        raise ValueError('The SDK profile must match the target RID')
    triplet = SDK_PROFILES[profile][1]
    if file_environment['VCPKG_TARGET_TRIPLET'] != triplet:
        raise ValueError('The SDK profile must match VCPKG_TARGET_TRIPLET in .env')
    versions = {repo: version(key, file_environment) for repo, key in required_versions(args.rid).items()}
    if args.rulesforge_live_version is not None:
        if profile != RULESFORGE_LIVE_PROFILE:
            raise ValueError(f'The RulesForge live qualification uses {RULESFORGE_LIVE_PROFILE}')
        versions['rulesforge'] = version('RULESFORGE_LIVE_VERSION',
            {'RULESFORGE_LIVE_VERSION': args.rulesforge_live_version})
    infra = Path(file_environment['VCPKG_CACHE_REPOSITORY_ROOT']).resolve()
    if run('git', '-C', infra, 'rev-parse', 'HEAD') != run(
            'git', '-C', infra, 'rev-parse', 'v' + versions['vcpkg-cache'] + '^{commit}'):
        raise ValueError('The infrastructure checkout must match VCPKG_CACHE_VERSION')
    if run('git', '-C', infra, 'status', '--porcelain'):
        raise ValueError('The selected infrastructure checkout has local changes')
    spec = importlib.util.spec_from_file_location(
        'archive_transport', infra / 'scripts/setup-compiler-toolchain.py')
    transport = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(transport)
    destination = root / 'build/dependencies'
    archives = destination / 'archives'
    archives.mkdir(parents=True, exist_ok=True)
    restored = {name: file_environment[name]
                for name in ('VCPKG_INSTALLED_DIR', 'RE2C_ROOT', 'LEMON_ROOT')}
    restored['VCPKG_CACHE_REPOSITORY_ROOT'] = infra.as_posix()
    if args.rid in ANDROID_ABIS:
        restored['ANDROID_ABI'] = ANDROID_ABIS[args.rid]
    releases = {}

    def release(repo):
        if repo not in releases:
            selected = json.loads(run('gh', 'api',
                f'repos/qigao/{repo}/releases/tags/v{versions[repo]}'))
            if selected['draft'] or selected['tag_name'] != 'v' + versions[repo]:
                raise ValueError('Expected an exact published release: ' + repo)
            releases[repo] = selected
        return releases[repo]

    def asset(repo, name):
        items = [a for a in release(repo)['assets'] if a['name'] == name]
        if len(items) != 1 or not re.fullmatch(r'sha256:[0-9a-f]{64}', items[0].get('digest', '')):
            raise ValueError(f'Missing unique SHA-256-qualified asset: {repo}/{name}')
        return items[0]

    def download(repo, name):
        item = asset(repo, name)
        archive = release_cache_path(archives, name, item)
        if not archive.exists():
            transport.verified_download(item['browser_download_url'], archive,
                                        item['digest'][7:], transport.MAX_ARCHIVE)
        digest = run('slate', 'fs', 'sha256', archive).split(maxsplit=1)[0]
        if digest != item['digest'][7:] or archive.stat().st_size != item['size']:
            raise ValueError('Release archive size/digest mismatch: ' + name)
        return archive, item

    def unpack_sdk(repo, archive, item, selected_profile):
        target = release_cache_path(destination, f'{repo}-{versions[repo]}-{selected_profile}', item)
        receipt = dict(repository=repo, version=versions[repo], profile=selected_profile,
                       sha256=item['digest'][7:])
        if target.exists():
            if json.loads((target / 'receipt.json').read_text()) != receipt:
                raise ValueError('SDK receipt mismatch; choose a fresh destination: ' + str(target))
        else:
            with tempfile.TemporaryDirectory(dir=destination) as temporary:
                staging = Path(temporary) / 'sdk'
                run('slate', 'fs', 'unpack', archive, staging)
                (staging / 'receipt.json').write_text(json.dumps(receipt) + '\n')
                staging.rename(target)
        return target

    restored_digests = {}

    def sdk(repo, prefix, config, selected_profile):
        name = f'{repo}-{versions[repo]}-{selected_profile}.tar'
        item = asset(repo, name)
        if repo == 'salts-base':
            metadata, _ = download(repo, f'{repo}-{versions[repo]}-manifest.json')
            manifest = json.loads(metadata.read_text(encoding='utf-8-sig'))
            producer, = [s for s in manifest['sdks'] if s['platform'] == selected_profile]
            if (manifest['schemaVersion'] != 1 or manifest['name'] != 'SaltsBase'
                    or manifest['repository'] != 'https://github.com/qigao/salts-base'
                    or manifest['version'] != versions[repo]
                    or manifest['tag'] != release(repo)['tag_name']
                    or manifest['dependencies']['release'] != 'v' + versions['vcpkg-cache']
                    or manifest['ci']['conclusion'] != 'success'
                    or not manifest['ci']['runId'] or producer['file'] != name
                    or producer['triplet'] != SDK_PROFILES[selected_profile][1]
                    or producer['sizeBytes'] != item['size']
                    or 'sha256:' + producer['sha256'] != item['digest']):
                raise ValueError('SaltsBase manifest does not qualify the selected SDK')
        elif repo == 'cmeta':
            metadata, _ = download(repo, f'{repo}-{versions[repo]}-manifest.json')
            manifest = json.loads(metadata.read_text(encoding='utf-8-sig'))
            producer, = [s for s in manifest['sdks'] if s['platform'] == selected_profile]
            if (manifest['schemaVersion'] != 1 or manifest['name'] != 'CMeta'
                    or manifest['version'] != versions[repo]
                    or manifest['repository'] != 'https://github.com/qigao/cmeta'
                    or manifest['ci']['conclusion'] != 'success'
                    or producer['file'] != name or producer['sizeBytes'] != item['size']
                    or 'sha256:' + producer['sha256'] != item['digest']
                    or manifest['dependencies']['vcpkg-cache'] != versions['vcpkg-cache']):
                raise ValueError('CMeta manifest does not qualify the selected SDK')
            required_base = manifest['dependencies']['SaltsBase']
            if required_base != versions['salts-base']:
                raise ValueError(f'CMeta {versions[repo]} release requires SaltsBase '
                                 f'{required_base}; selected {versions["salts-base"]}. '
                                 'A matching published CMeta SDK is required.')
        elif repo in ('salts-utils', 'salts-cnet'):
            metadata, _ = download(repo, f'{repo}-{versions[repo]}-manifest.json')
            manifest = json.loads(metadata.read_text(encoding='utf-8-sig'))
            producer, = [s for s in manifest['sdks'] if s['profile'] == selected_profile]
            if (manifest['schema'] != 1 or manifest['repository'] != 'qigao/' + repo
                    or manifest['version'] != versions[repo] or manifest['tag'] != release(repo)['tag_name']
                    or producer['file'] != name or producer['sizeBytes'] != item['size']
                    or 'sha256:' + producer['sha256'] != item['digest']):
                raise ValueError(f'{repo} manifest does not qualify {name}')
            if repo == 'salts-utils':
                check_producer(repo, manifest, producer)
                if any(manifest['dependencies'][key] != versions[dep] for key, dep in (
                        ('SaltsBase', 'salts-base'), ('CMeta', 'cmeta'), ('vcpkg-cache', 'vcpkg-cache'))):
                    raise ValueError('SaltsUtils manifest requires a different SDK set')
            else:
                check_cnet_producer(manifest, producer, versions, triplet)
        elif repo == 'chttp':
            metadata, _ = download(repo, f'{repo}-{versions[repo]}-manifest.json')
            manifest = json.loads(metadata.read_text(encoding='utf-8-sig'))
            producer, = [s for s in manifest['sdks'] if s['profile'] == selected_profile]
            dependencies = manifest['dependencies']
            run_info = json.loads(run('gh', 'api',
                f'repos/qigao/chttp/actions/runs/{manifest["producer_run"]}'))
            if (manifest['schema'] != 1 or manifest['repository'] != 'qigao/chttp'
                    or manifest['build_system'] != 'slate' or manifest['slate_package'] != 'chttp_sdk'
                    or manifest['version'] != versions[repo]
                    or run_info['conclusion'] != 'success'
                    or run_info['head_sha'] != manifest['commit']
                    or producer['asset'] != name or producer['sizeBytes'] != item['size']
                    or 'sha256:' + producer['sha256'] != item['digest']
                    or producer['sdk_manifest']['profile'] != selected_profile
                    or any(dependencies[key] != versions[dependency] for key, dependency in (
                        ('SaltsBase', 'salts-base'), ('CMeta', 'cmeta'),
                        ('SaltsCNet', 'salts-cnet'), ('SaltsUtils', 'salts-utils'),
                        ('vcpkg-cache', 'vcpkg-cache')))):
                raise ValueError('CHttp manifest does not qualify the selected SDK/dependency set')
        elif repo == 'turbodb':
            metadata, _ = download(repo, f'{repo}-{versions[repo]}-manifest.json')
            manifest = json.loads(metadata.read_text(encoding='utf-8-sig'))
            producer, = [s for s in manifest['sdks'] if s['profile'] == selected_profile]
            check_producer(repo, manifest, producer)
            if (manifest['schema'] != 1 or manifest['repository'] != 'qigao/turbodb'
                    or manifest['version'] != versions[repo]
                    or manifest['tag'] != release(repo)['tag_name']
                    or producer['file'] != name or producer['sizeBytes'] != item['size']
                    or 'sha256:' + producer['sha256'] != item['digest']
                    or producer['sdk_manifest']['profile'] != selected_profile
                    or producer['sdk_manifest']['cache_version'] != versions['vcpkg-cache']
                    or any(manifest['dependencies'][key] != versions[dep] for key, dep in (
                        ('SaltsBase', 'salts-base'), ('CMeta', 'cmeta'),
                        ('SaltsCNet', 'salts-cnet'), ('SaltsUtils', 'salts-utils'),
                        ('vcpkg-cache', 'vcpkg-cache')))):
                raise ValueError('TurboDB manifest does not qualify the selected SDK')
        if repo in ('chttp', 'turbodb'):
            check_shared_sdk_digests(repo, producer['sdk_manifest'], restored_digests)
        archive, item = download(repo, name)
        target = unpack_sdk(repo, archive, item, selected_profile)
        if not (target / config).is_file():
            raise ValueError('Incomplete SDK: ' + str(target / config))
        restored[prefix + '_ROOT'] = target.as_posix()
        restored_digests[repo] = item['digest'][7:]
        print(f'Restored {repo} {versions[repo]} ({selected_profile})', file=sys.stderr)

    sdk('salts-base', 'SALTS_BASE', 'include/core/platform.h', profile)
    sdk('cmeta', 'CMETA', 'include/cstl.h', profile)
    sdk('salts-utils', 'SALTS_UTILS', 'include/data_bind_binary_endian.h', profile)
    if args.rid not in ANDROID_ABIS:
        restored['SALTS_IDLC_ROOT'] = restored['SALTS_UTILS_ROOT']
        restored['SALTS_IDLC_BASE_ROOT'] = restored['SALTS_BASE_ROOT']
    restored['SALTS_CNET_VERSION'] = versions['salts-cnet']
    cnet_profile = {'windows-llvm-mingw-x64': 'windows-x64',
                    'windows-llvm-mingw-arm64': 'windows-arm64',
                    'linux-clang-x64': 'linux-x64', 'linux-clang-arm64': 'linux-arm64',
                    'macos-clang-arm64': 'macos-arm64'}.get(profile, profile)
    sdk('salts-cnet', 'SALTS_CORE', 'include/cnet/cnet.h', cnet_profile)
    restored['SALTS_CNET_ROOT'] = restored['SALTS_CORE_ROOT']
    sdk('chttp', 'CHTTP', 'share/slate/chttp_sdk/pkg.json', profile)
    if 'turbodb' in versions:
        sdk('turbodb', 'TURBODB', 'include/turbodb/types.h', profile)
    if 'rulesforge' in versions:
        repo = 'rulesforge'
        archive, item = download(repo, f'{repo}-{versions[repo]}-{profile}.tar.gz')
        installed = unpack_sdk(repo, archive, item, profile) / args.rid
        manifest = json.loads((installed / 'rulesforge-sdk-manifest.json').read_text(encoding='utf-8-sig'))
        check_rulesforge_producer(manifest, versions[repo], profile, args.rid)
        restored['RULESFORGE_LIVE_ROOT'] = installed.as_posix()
        restored['RULESFORGE_LIVE_VERSION'] = versions[repo]
    if args.rid.startswith('windows-'):
        ver = version('OPENWTL_VERSION', file_environment)
        archive = archives / f'OpenWTL-{ver}.zip'
        expected = file_environment['OPENWTL_SHA256'].lower()
        if not archive.exists():
            transport.verified_download(
                f'https://codeload.github.com/qigao/OpenWTL/zip/refs/tags/v{ver}',
                archive, expected, transport.MAX_ARCHIVE, initial_hosts=('codeload.github.com',))
        if run('slate', 'fs', 'sha256', archive).split(maxsplit=1)[0] != expected:
            raise ValueError('OpenWTL archive SHA-256 differs from OPENWTL_SHA256')
        source = destination / f'OpenWTL-{ver}-{expected[:12]}'
        if not source.exists():
            with tempfile.TemporaryDirectory(dir=destination) as temporary:
                run('slate', 'fs', 'unpack', archive, temporary)
                (Path(temporary) / f'OpenWTL-{ver}').rename(source)
        restored['FLOWIE_OPENWTL_ROOT'] = source.as_posix()
    write_restore_result(environment_file, file_environment, restored)


RULESFORGE_LIVE_PROFILE = 'windows-llvm-mingw-x64'
VERSIONS = {'vcpkg-cache': 'VCPKG_CACHE_VERSION', 'salts-base': 'SALTS_BASE_VERSION',
            'cmeta': 'CMETA_VERSION', 'salts-utils': 'SALTS_UTILS_VERSION',
            'salts-cnet': 'SALTS_CORE_VERSION', 'chttp': 'CHTTP_VERSION',
            'turbodb': 'TURBODB_VERSION'}
SDK_RECEIPT_FIELDS = frozenset(VERSIONS.values()) | {
    'VCPKG_ROOT', 'VCPKG_CACHE_REPOSITORY_ROOT', 'VCPKG_INSTALLED_DIR', 'VCPKG_TARGET_TRIPLET',
    'SHARED_DEPENDENCY_ROOT', 'LEMON_ROOT', 'RE2C_ROOT', 'FLOWIE_RE2C_ROOT',
    'LLVM_MINGW_ROOT', 'LLVM_MINGW_TARGET', 'VSDEVCMD_BAT', 'MSVC_TARGET_TRIPLET',
    'LLVM_NATIVE_TARGET_TRIPLET', 'GCC_TARGET_TRIPLET', 'GCC_C_COMPILER', 'GCC_CXX_COMPILER',
    'ANDROID_NDK_HOME', 'ANDROID_NDK_TOOLCHAIN_DIR', 'ANDROID_ABI',
    'SALTS_BASE_ROOT', 'CMETA_ROOT', 'SALTS_UTILS_ROOT', 'SALTS_CORE_ROOT',
    'SALTS_CNET_ROOT', 'SALTS_CNET_VERSION', 'CHTTP_ROOT', 'TURBODB_ROOT',
    'SALTS_IDLC_ROOT', 'SALTS_IDLC_BASE_ROOT', 'OPENWTL_VERSION', 'OPENWTL_SHA256',
    'FLOWIE_OPENWTL_ROOT', 'TURBORAFT_VERSION', 'TURBORAFT_ROOT',
    'RULESFORGE_LIVE_ROOT', 'RULESFORGE_LIVE_VERSION',
}
ENVIRONMENT_FILE_FIELDS = frozenset(VERSIONS.values()) | {
    'VCPKG_ROOT', 'VCPKG_CACHE_REPOSITORY_ROOT', 'VCPKG_BINARY_SOURCES',
    'VSDEVCMD_BAT', 'MSVC_TARGET_TRIPLET',
    'LLVM_NATIVE_TARGET_TRIPLET', 'GCC_TARGET_TRIPLET', 'GCC_C_COMPILER',
    'GCC_CXX_COMPILER', 'LLVM_MINGW_ROOT', 'LLVM_MINGW_TARGET',
    'ANDROID_NDK_HOME', 'ANDROID_NDK_TOOLCHAIN_DIR', 'ANDROID_ABI', 'TURBODB_ROOT',
    'VCPKG_INSTALLED_DIR', 'VCPKG_TARGET_TRIPLET', 'RE2C_ROOT', 'LEMON_ROOT',
    'SHARED_DEPENDENCY_ROOT',
    'OPENWTL_VERSION', 'OPENWTL_SHA256',
    'TURBORAFT_VERSION', 'TURBORAFT_ROOT',
    'RULESFORGE_LIVE_VERSION',
    'SALTS_BASE_ROOT', 'CMETA_ROOT', 'SALTS_UTILS_ROOT', 'SALTS_CORE_ROOT',
    'SALTS_CNET_ROOT', 'SALTS_CNET_VERSION', 'CHTTP_ROOT',
    'SALTS_IDLC_ROOT', 'SALTS_IDLC_BASE_ROOT'
}
ANDROID_ABIS = {'android-arm64-v8a': 'arm64-v8a', 'android-x86_64': 'x86_64'}
PROFILES = {'windows-x64': ('windows-msvc-x64', 'x64-windows'),
            'windows-arm64': ('windows-msvc-arm64', 'arm64-windows'),
            'linux-x64': ('linux-clang-x64', 'x64-linux'),
            'linux-arm64': ('linux-clang-arm64', 'arm64-linux'),
            'macos-arm64': ('macos-clang-arm64', 'arm64-osx'),
            'android-arm64-v8a': ('android-arm64', 'arm64-android'),
            'android-x86_64': ('android-x64', 'x64-android')}
SDK_PROFILES = {profile: (rid, triplet) for rid, (profile, triplet) in PROFILES.items()}
SDK_PROFILES.update({'windows-llvm-mingw-x64': ('windows-x64', 'qigao-x64-windows-llvm-mingw'),
                     'windows-llvm-mingw-arm64': ('windows-arm64', 'qigao-arm64-windows-llvm-mingw'),
                     'linux-gcc-x64': ('linux-x64', 'x64-linux'),
                     'linux-gcc-arm64': ('linux-arm64', 'arm64-linux')})

if __name__ == '__main__':
    main()
