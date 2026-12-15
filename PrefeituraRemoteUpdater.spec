# Windows worker is deliberately an onedir bundle: privileged onefile
# extraction into a temporary directory is not appropriate for deployment.
a = Analysis(
    ['agent/update_helper.py'],
    pathex=[], binaries=[], datas=[], hiddenimports=[], hookspath=[],
    hooksconfig={}, runtime_hooks=[], excludes=[], noarchive=False, optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True, name='VyntraUpdater',
    debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
    console=True, uac_admin=False, uac_uiaccess=False,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name='VyntraUpdater')
