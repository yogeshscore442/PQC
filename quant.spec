# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

_oqs_bin = os.path.abspath(os.path.join("app", "crypto", "bin"))
os.environ["OQS_INSTALL_PATH"] = _oqs_bin
os.environ["PATH"] = _oqs_bin + os.pathsep + os.environ.get("PATH", "")

hidden_imports = [
    "engineio.async_drivers.threading",
    "flask_socketio",
    "flask_cors",
    "flask_sqlalchemy",
    "sqlalchemy.sql.default_comparator",
    "simple_websocket",
    "wsproto",
    "bidict",
    "limits.storage",
    "ascon",
    "bcrypt",
    "cryptography",
    "pyotp",
    "oqs",
    "oqs.oqs",
    "dns",
    "dotenv",
    "app.auth.routes",
    "app.api.routes",
    "app.mail.mail_routes",
    "app.files.file_routes",
    "app.keys.key_routes",
    "app.audit.audit_routes",
    "app.chat.events",
    "app.crypto.tls_cert",
    "app.desktop",
    "webview",
    "webview.platforms.edgechromium",
    "webview.platforms.winforms",
    "clr",
    "pythonnet",
    "clr_loader",
    "pystray",
    "pystray._win32",
    "PIL",
    "PIL.Image",
]
hidden_imports += collect_submodules("engineio")
hidden_imports += collect_submodules("socketio")
hidden_imports += collect_submodules("webview")

datas = [
    ("app/templates", "app/templates"),
    ("app/static", "app/static"),
    ("app/crypto/bin", "app/crypto/bin"),
    ("scripts/quant_icon.ico", "scripts"),
]
datas += collect_data_files("oqs")
datas += collect_data_files("webview")
datas += collect_data_files("pythonnet")
datas += collect_data_files("clr_loader")

binaries = [
    ("app/crypto/bin/liboqs.dll", "app/crypto/bin"),
    ("app/crypto/bin/liboqs-9.dll", "app/crypto/bin"),
    ("app/crypto/bin/oqs.dll", "app/crypto/bin"),
]

excludes = [
    "torch", "torchvision", "torchaudio", "tensorflow", "tensorboard", "keras",
    "transformers", "spacy", "thinc", "nltk", "cv2", "scipy", "pandas",
    "matplotlib", "sklearn", "scikit-learn", "skimage", "numba", "llvmlite",
    "PySide6", "PyQt5", "PyQt6", "shiboken6", "tkinter", "IPython",
    "jupyter", "notebook", "pytest", "hypothesis", "streamlit", "fastapi",
    "uvicorn", "django", "celery", "wandb", "datasets", "onnxruntime",
]

a = Analysis(
    ["run.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="QUANT",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="scripts/quant_icon.ico",
)
