"""Plan by default. Build trusted sources in fresh staging; never installs an agent."""
import argparse
import ast
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]


def iscc_path():
    candidates=[os.environ.get('VYNTRA_ISCC'), shutil.which('ISCC')]
    if os.environ.get('LOCALAPPDATA'):
        candidates.append(str(Path(os.environ['LOCALAPPDATA'])/'Programs/Inno Setup 6/ISCC.exe'))
    for key in ('ProgramFiles(x86)','ProgramFiles'):
        if os.environ.get(key): candidates.append(str(Path(os.environ[key])/'Inno Setup 6/ISCC.exe'))
    return next((str(Path(p).resolve()) for p in candidates if p and Path(p).is_file()),None)


def source_files(root):
    paths=sorted((root/'agent').rglob('*.py'))
    paths += sorted((root/'native').rglob('*'))
    paths = [path for path in paths if path.is_file()]
    paths += [root/'tools/build_windows.py',root/'PrefeituraRemoteCliente.spec',root/'PrefeituraRemoteUpdater.spec',root/'installer/cliente/Vyntra.ico',
              root/'installer/cliente/PrefeituraRemoteCliente.iss',root/'installer/cliente/vyntra-version.txt',
              root/'installer/cliente/vyntra-wizard.bmp',root/'installer/cliente/vyntra-wizard-small.bmp']
    return paths


def stage_sources(root,stage):
    hashes={}
    for source in source_files(root):
        if source.is_symlink() or not source.resolve().is_relative_to(root.resolve()):
            raise ValueError('Source escapes project root')
        relative=source.relative_to(root)
        target=stage/relative
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(source,target)
        hashes[relative.as_posix()]=hashlib.sha256(target.read_bytes()).hexdigest()
    return hashes


def sources_match(root, hashes):
    """Detect changes or new/removed build inputs after staging."""
    current = {}
    for source in source_files(root):
        if source.is_symlink() or not source.resolve().is_relative_to(root.resolve()):
            return False
        current[source.relative_to(root).as_posix()] = hashlib.sha256(source.read_bytes()).hexdigest()
    return current == hashes


def source_version(root):
    """Require Python, Inno and PE resource metadata to name the same release."""
    init = ast.parse((root/'agent/__init__.py').read_text(encoding='utf-8'))
    versions = [ast.literal_eval(node.value) for node in init.body
                if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == '__version__']
    inno = re.findall(r'^#define\s+MyAppVersion\s+"([^"]+)"\s*$',
                      (root/'installer/cliente/PrefeituraRemoteCliente.iss').read_text(encoding='utf-8'), re.M)
    if len(versions) != 1 or len(inno) != 1 or versions[0] != inno[0] or not isinstance(versions[0], str):
        raise ValueError('Python and installer versions differ or are ambiguous')
    version = versions[0]
    if not re.fullmatch(r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)', version):
        raise ValueError('Build version must have three stable numeric components')
    numbers = tuple(int(part) for part in version.split('.')) + (0,)
    if any(part > 65535 for part in numbers):
        raise ValueError('Build version component exceeds PE limit')
    resource = ast.parse((root/'installer/cliente/vyntra-version.txt').read_text(encoding='utf-8'))
    records = [node for node in ast.walk(resource) if isinstance(node, ast.Call)
               and isinstance(node.func, ast.Name) and node.func.id == 'FixedFileInfo']
    if len(records) != 1:
        raise ValueError('PE version resource is ambiguous')
    metadata = {item.arg: ast.literal_eval(item.value) for item in records[0].keywords
                if item.arg in ('filevers', 'prodvers')}
    if metadata != {'filevers': numbers, 'prodvers': numbers}:
        raise ValueError('PE resource version differs from source version')
    return version


def plan():
    return {'platform':sys.platform,'python':sys.version.split()[0],
            'pyinstaller_available':importlib.util.find_spec('PyInstaller') is not None,
            'inno_available':iscc_path() is not None,
            'installs_agent':False,'desktop_tested':False,'credentials_required_at_build':False}


def inspect_client_manifest(path):
    import pefile
    pe=pefile.PE(str(path))
    try:
        if pe.FILE_HEADER.Machine!=0x8664: raise RuntimeError('Expected x64 client')
        if pe.OPTIONAL_HEADER.Subsystem!=2: raise RuntimeError('Expected Windows GUI subsystem')
        levels=[]
        for resource in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if resource.id != 24: continue
            for item in resource.directory.entries:
                for language in item.directory.entries:
                    data=language.data.struct
                    tree=ET.fromstring(pe.get_data(data.OffsetToData,data.Size))
                    levels.extend(node.attrib for node in tree.iter() if node.tag.endswith('requestedExecutionLevel'))
        if not levels or any(v.get('level')!='asInvoker' or v.get('uiAccess','false')!='false' for v in levels):
            raise RuntimeError('Unexpected elevation/UIAccess manifest')
        fixed = pe.VS_FIXEDFILEINFO
        if len(fixed) != 1:
            raise RuntimeError('Expected exactly one PE fixed version')
        file_version = fixed[0].FileVersionMS >> 16, fixed[0].FileVersionMS & 0xffff, fixed[0].FileVersionLS >> 16, fixed[0].FileVersionLS & 0xffff
        product_version = fixed[0].ProductVersionMS >> 16, fixed[0].ProductVersionMS & 0xffff, fixed[0].ProductVersionLS >> 16, fixed[0].ProductVersionLS & 0xffff
        return {'architecture':'x64','subsystem':'Windows GUI','execution_level':'asInvoker','ui_access':False,
                'file_version':'.'.join(map(str, file_version)), 'product_version':'.'.join(map(str, product_version))}
    finally:
        pe.close()


def inspect_authenticode(path):
    """Report Windows' signature verdict; never treat an unavailable check as valid."""
    command = [str(Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'),
               '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
               "(Get-AuthenticodeSignature -LiteralPath $env:VYNTRA_BUILD_INSPECT_PATH).Status.ToString()"]
    env = dict(os.environ, VYNTRA_BUILD_INSPECT_PATH=str(path))
    try:
        result = subprocess.run(command, env=env, capture_output=True, text=True,
                                timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return 'CheckUnavailable'
    status = result.stdout.strip()
    known = {'Valid', 'NotSigned', 'HashMismatch', 'NotTrusted', 'NotSupportedFileFormat', 'Incompatible'}
    return status if result.returncode == 0 and status in known else 'CheckUnavailable'


def sign_authenticode(path, *, signtool, thumbprint, timestamp_url):
    """Sign with a certificate already in the Windows store or its hardware provider.

    The certificate selector is not the signature digest: /fd sha256 and
    /td sha256 select SHA-256 even though Windows identifies certs by SHA-1.
    No private key or password is passed on the command line.
    """
    signer = Path(signtool)
    if not signer.is_absolute() or not signer.is_file():
        raise ValueError('SignTool must be an existing absolute path')
    if not re.fullmatch(r'[0-9a-fA-F]{40}', thumbprint):
        raise ValueError('Certificate thumbprint must contain 40 hex characters')
    parsed = urlsplit(timestamp_url)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or any(ord(c) < 32 for c in timestamp_url)):
        raise ValueError('Timestamp server must be a valid HTTPS URL')
    result = subprocess.run([str(signer), 'sign', '/sha1', thumbprint, '/fd', 'sha256',
                             '/tr', timestamp_url, '/td', 'sha256', str(path)],
                            capture_output=True, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode != 0:
        raise RuntimeError('Authenticode signing or timestamp failed')
    verification = subprocess.run([str(signer), 'verify', '/pa', '/tw', str(path)],
                                  capture_output=True, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW)
    if verification.returncode != 0 or inspect_authenticode(path) != 'Valid':
        raise RuntimeError('Authenticode signing or Windows verification failed')


def compile_native_guard(compiler, stage, destination, certificate_der, certificate_sha256):
    """Compile the native verifier after the helper has been authenticated.

    The generated table is deliberately made from the exact helper bundle.
    Compilation is separate from PyInstaller so a missing native tool fails
    explicitly instead of silently falling back to Python-only verification.
    """
    from tools.prepare_bootstrap_table import prepare_table
    compiler = Path(compiler)
    certificate_der = Path(certificate_der)
    if not compiler.is_absolute() or not compiler.is_file():
        raise ValueError('Native compiler must be an existing absolute file')
    if not certificate_der.is_absolute() or not certificate_der.is_file():
        raise ValueError('Signer certificate must be an existing absolute file')
    if not re.fullmatch(r'[0-9a-fA-F]{64}', certificate_sha256):
        raise ValueError('Signer certificate SHA-256 must contain 64 hex characters')
    bundle = stage / 'dist' / 'VyntraUpdater'
    generated = stage / 'native' / 'vyntra_compiled_bundle_table.h'
    generated.write_bytes(prepare_table(bundle, certificate_der.read_bytes(), certificate_sha256))
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    command = [str(compiler), 'cc', '-target', 'x86_64-windows-gnu', '-std=c11', '-O2',
               '-Wall', '-Wextra', '-Werror', '-shared', '-I', str(stage / 'native'),
               str(stage / 'native' / 'vyntra_acl.c'),
               str(stage / 'native' / 'vyntra_authenticode.c'),
               str(stage / 'native' / 'vyntra_file_guard.c'),
               str(stage / 'native' / 'vyntra_bundle_guard.c'),
               str(stage / 'native' / 'vyntra_runtime_guard.c'),
               '-lkernel32', '-lntdll', '-lshell32', '-lbcrypt', '-lwintrust',
               '-lcrypt32', '-ladvapi32', '-o', str(destination)]
    result = subprocess.run(command, cwd=stage, capture_output=True, timeout=300,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode != 0 or not destination.is_file():
        raise RuntimeError('Native verifier compilation failed')
    return destination


def execute(output,*,client_only=False,epoch=1794787200,with_update_helper=False,update_public_key=None,
            update_root_key=None, update_policy=None, native_compiler=None,
            signer_certificate_der=None, signer_certificate_sha256=None,
            trust_profile=None, signing=None):
    if sys.platform!='win32': raise RuntimeError('Windows build requires Windows')
    compiler=iscc_path()
    if not client_only and compiler is None:
        raise RuntimeError('ISCC unavailable; use --client-only for an explicitly partial build')
    if not plan()['pyinstaller_available']: raise RuntimeError('PyInstaller unavailable; no package installed automatically')
    public_key=None
    if any(value is not None for value in (update_root_key, update_policy)):
        if (update_root_key is None or update_policy is None or not with_update_helper
                or client_only or update_public_key is None):
            raise ValueError('Trust policy requires helper, installer and release key')
    if any(value is not None for value in (native_compiler, signer_certificate_der,
                                           signer_certificate_sha256)):
        if (not with_update_helper or client_only or native_compiler is None
                or signer_certificate_der is None or signer_certificate_sha256 is None
                or signing is None):
            raise ValueError('Native verifier requires helper, certificate and Authenticode signing')
    if update_public_key is not None:
        if not with_update_helper or client_only:
            raise ValueError('Public key requires an installer with the update helper')
        key_path=Path(update_public_key)
        if key_path.is_symlink() or not key_path.is_file():
            raise ValueError('Public key must be an ordinary local file')
        public_key=key_path.read_bytes()
        if len(public_key)!=32:
            raise ValueError('Ed25519 public key must contain exactly 32 raw bytes')
    root_key_bytes = None
    policy_bytes = None
    if update_root_key is not None:
        root_path = Path(update_root_key)
        policy_path = Path(update_policy)
        for path, label in ((root_path, 'Update root key'), (policy_path, 'Update policy')):
            if path.is_symlink() or not path.is_file() or not path.is_absolute():
                raise ValueError(f'{label} must be an existing absolute ordinary file')
        root_key_bytes = root_path.read_bytes()
        policy_bytes = policy_path.read_bytes()
        if len(root_key_bytes) != 32 or not 1 <= len(policy_bytes) <= 65536:
            raise ValueError('Invalid update root or policy size')
    trust_profile_hash = None
    if trust_profile is not None:
        if public_key is None or root_key_bytes is None or policy_bytes is None:
            raise ValueError('Trust profile requires release key, root key and policy')
        from tools.trust_profile import verify_profile
        trust_profile_hash = verify_profile(
            trust_profile, release_key=public_key, root_key=root_key_bytes,
            policy=policy_bytes, certificate_sha256=signer_certificate_sha256)
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=True)
    report_path=output/'build-report.json'
    with report_path.open('x',encoding='utf-8') as report_file:
        report=dict(plan(),status='failed',installer_built=False,client_built=False,
                    signature_verified=False,source_date_epoch=epoch,
                    build_isolation='fresh temporary staging on development host',disposable_guest_used=False,
                    native_guard_built=False)
        try:
            with tempfile.TemporaryDirectory(prefix='prefeitura-build-') as directory:
                stage=Path(directory)
                if not stage.name.startswith('prefeitura-build-') or stage.parent.resolve()!=Path(tempfile.gettempdir()).resolve():
                    raise RuntimeError('Unexpected build staging root')
                report['source_sha256']=stage_sources(ROOT,stage)
                report['version'] = source_version(stage)
                if public_key is not None:
                    (stage/'installer/cliente/update-public-key.bin').write_bytes(public_key)
                    report['update_public_key_sha256']=hashlib.sha256(public_key).hexdigest()
                if root_key_bytes is not None:
                    (stage/'installer/cliente/update-root-key.bin').write_bytes(root_key_bytes)
                    (stage/'installer/cliente/update-trust-policy.json').write_bytes(policy_bytes)
                    report['update_root_key_sha256'] = hashlib.sha256(root_key_bytes).hexdigest()
                    report['update_policy_sha256'] = hashlib.sha256(policy_bytes).hexdigest()
                if trust_profile_hash is not None:
                    report['trust_profile_sha256'] = trust_profile_hash
                # Names/versions only. Never include raw environment, URLs or credentials.
                packages=sorted((d.metadata['Name'],d.version) for d in importlib.metadata.distributions() if d.metadata['Name'])
                report['observed_packages']=dict(packages)
                (output/'observed.constraints.txt').write_text(''.join(f'{name}=={version}\n' for name,version in packages),encoding='utf-8')
                env={k:v for k,v in os.environ.items() if not k.upper().startswith(('PREFEITURA_','PYTHONPATH','PYTHONHOME'))}
                env.update(PYTHONHASHSEED='0',SOURCE_DATE_EPOCH=str(epoch),PYTHONDONTWRITEBYTECODE='1',
                           PYINSTALLER_CONFIG_DIR=str(stage/'cache'),TEMP=str(stage/'tmp'),TMP=str(stage/'tmp'),
                           PYTHONIOENCODING='utf-8')
                (stage/'tmp').mkdir()
                command=[sys.executable,'-B','-m','PyInstaller','--noconfirm','--distpath',str(stage/'dist'),
                         '--workpath',str(stage/'work'),'PrefeituraRemoteCliente.spec']
                with (output/'pyinstaller.log').open('xb') as log:
                    built=subprocess.run(command,cwd=stage,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=600,
                                         creationflags=subprocess.CREATE_NO_WINDOW)
                if built.returncode: raise RuntimeError('PyInstaller failed; see build log')
                client=stage/'dist/Vyntra.exe'
                if signing is not None:
                    sign_authenticode(client, **signing)
                report['client_manifest']=inspect_client_manifest(client)
                expected_pe = report['version'] + '.0'
                if any(report['client_manifest'][key] != expected_pe for key in ('file_version', 'product_version')):
                    raise RuntimeError('Packaged client PE version differs from source')
                smoke_path=stage/'self-check.json'
                smoke=subprocess.run([str(client),'--distribution-self-check',str(smoke_path)],cwd=stage,env=env,capture_output=True,
                                     timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
                (output/'self-check.stderr.log').write_bytes(smoke.stderr)
                if smoke.returncode: raise RuntimeError('Packaged client self-check failed')
                (output/'self-check.json').write_bytes(smoke_path.read_bytes())
                result=json.loads(smoke_path.read_text(encoding='utf-8'))
                if (result.get('version') != report['version']
                        or result.get('managed_schema')!='prefeitura-managed-v1'
                        or result.get('acl_exercised') is not False
                        or result.get('tray_module')!='WindowsTray'
                        or result.get('icon_packaged') is not True):
                    raise RuntimeError('Unexpected packaged self-check')
                report['client_self_check']=result
                destination=output/client.name
                with destination.open('xb') as file: file.write(client.read_bytes())
                report['authenticode']={'client':inspect_authenticode(destination)}
                report.update(client_built=True,client_sha256=hashlib.sha256(destination.read_bytes()).hexdigest())
                if with_update_helper:
                    command=[sys.executable,'-B','-m','PyInstaller','--noconfirm','--distpath',str(stage/'dist'),
                             '--workpath',str(stage/'work'),'PrefeituraRemoteUpdater.spec']
                    with (output/'updater-pyinstaller.log').open('xb') as log:
                        built=subprocess.run(command,cwd=stage,env=env,stdout=log,stderr=subprocess.STDOUT,
                                             timeout=600,creationflags=subprocess.CREATE_NO_WINDOW)
                    if built.returncode: raise RuntimeError('Updater build failed; see build log')
                    helper=stage/'dist/VyntraUpdater/VyntraUpdater.exe'
                    if signing is not None:
                        sign_authenticode(helper, **signing)
                    smoke=subprocess.run([str(helper),'--distribution-self-check'],cwd=stage,env=env,
                                         capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
                    if smoke.returncode or json.loads(smoke.stdout) != {'worker':'vyntra-update','packaging':'onedir'}:
                        raise RuntimeError('Updater self-check failed')
                    shutil.copytree(helper.parent,output/'VyntraUpdater')
                    report['authenticode']['helper']=inspect_authenticode(output/'VyntraUpdater/VyntraUpdater.exe')
                    report['update_helper_sha256'] = {
                        path.relative_to(helper.parent).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                        for path in sorted(helper.parent.rglob('*')) if path.is_file()
                    }
                    report.update(update_helper_built=True,
                                  update_helper_scheduled=not client_only,
                                  update_helper_installed=False,
                                  update_helper_in_installer=not client_only)
                    if native_compiler is not None:
                        native = compile_native_guard(native_compiler, stage,
                                                      stage / 'dist' / 'VyntraNativeGuard.dll',
                                                      signer_certificate_der,
                                                      signer_certificate_sha256)
                        sign_authenticode(native, **signing)
                        target = output / native.name
                        with target.open('xb') as file:
                            file.write_bytes(native.read_bytes())
                        report['authenticode']['native_guard'] = inspect_authenticode(target)
                        report['native_guard_sha256'] = hashlib.sha256(target.read_bytes()).hexdigest()
                        report['native_guard_built'] = True
                if not client_only:
                    with (output/'inno.log').open('xb') as log:
                        installer_command=[compiler]
                        if with_update_helper:
                            installer_command.append('/DVyntraIncludeUpdater')
                        if public_key is not None:
                            installer_command.append('/DVyntraIncludeUpdateKey')
                        if root_key_bytes is not None:
                            installer_command.append('/DVyntraIncludeUpdatePolicy')
                        if native_compiler is not None:
                            installer_command.append('/DVyntraIncludeNativeGuard')
                        installer_command.append('installer/cliente/PrefeituraRemoteCliente.iss')
                        installed=subprocess.run(installer_command,cwd=stage,env=env,
                                                 stdout=log,stderr=subprocess.STDOUT,timeout=300,creationflags=subprocess.CREATE_NO_WINDOW)
                    if installed.returncode: raise RuntimeError('ISCC failed; see build log')
                    setup=stage/'dist/Vyntra-Setup.exe'
                    if signing is not None:
                        sign_authenticode(setup, **signing)
                    with (output/setup.name).open('xb') as file: file.write(setup.read_bytes())
                    report['authenticode']['installer']=inspect_authenticode(output/setup.name)
                    report.update(installer_built=True,installer_sha256=hashlib.sha256(setup.read_bytes()).hexdigest())
                report['signature_verified'] = all(value == 'Valid' for value in report['authenticode'].values())
                report['source_matches_current'] = sources_match(ROOT, report['source_sha256'])
                if not report['source_matches_current']:
                    raise RuntimeError('Sources changed during build; produce a fresh build')
                report['status']='client_only' if client_only else 'packages_built_not_installed'
        except Exception as error:
            report['error_type']=type(error).__name__
            report['status']='failed'
        json.dump(report,report_file,indent=2)
    print(json.dumps({k:report[k] for k in ('status','client_built','installer_built','signature_verified')},indent=2))
    return int(report['status']=='failed')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute',action='store_true')
    parser.add_argument('--client-only',action='store_true')
    parser.add_argument('--with-update-helper',action='store_true',
                        help='Include the protected updater bundle; the installer provisions its SYSTEM task')
    parser.add_argument('--update-public-key',help='Trusted local Ed25519 public key (32 raw bytes)')
    parser.add_argument('--update-root-key',help='Offline update-policy root public key (32 raw bytes)')
    parser.add_argument('--update-policy',help='Root-signed update trust policy')
    parser.add_argument('--native-compiler',help='Absolute Zig compiler used for the native verifier')
    parser.add_argument('--signer-certificate-der',help='Signer certificate DER used by the native verifier pin')
    parser.add_argument('--signer-certificate-sha256',help='Independent SHA-256 of the signer certificate DER')
    parser.add_argument('--trust-profile',help='Public JSON profile pinning operational trust artifacts')
    parser.add_argument('--signtool', help='Absolute path to Windows SDK signtool.exe')
    parser.add_argument('--signing-thumbprint', help='Certificate SHA-1 thumbprint in Windows certificate store')
    parser.add_argument('--timestamp-url', help='HTTPS RFC 3161 timestamp service URL')
    parser.add_argument('--output',default='artifacts/windows-build')
    parser.add_argument('--source-date-epoch',type=int,default=1794787200)
    args=parser.parse_args()
    signing_values = (args.signtool, args.signing_thumbprint, args.timestamp_url)
    if any(signing_values) and not all(signing_values):
        parser.error('Authenticode requires --signtool, --signing-thumbprint and --timestamp-url together')
    signing = dict(signtool=args.signtool, thumbprint=args.signing_thumbprint,
                   timestamp_url=args.timestamp_url) if all(signing_values) else None
    if not args.execute:
        print(json.dumps(dict(plan(),status='plan_only'),indent=2)); return 0
    if args.source_date_epoch<315532800: parser.error('SOURCE_DATE_EPOCH must be at least 1980-01-01')
    return execute(args.output,client_only=args.client_only,epoch=args.source_date_epoch,
                   with_update_helper=args.with_update_helper,update_public_key=args.update_public_key,
                   update_root_key=args.update_root_key, update_policy=args.update_policy,
                   native_compiler=args.native_compiler,
                   signer_certificate_der=args.signer_certificate_der,
                   signer_certificate_sha256=args.signer_certificate_sha256,
                   trust_profile=args.trust_profile,
                   signing=signing)


if __name__=='__main__': raise SystemExit(main())
