# SPDX-License-Identifier: GPL-3.0-only
# Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
# Forks must keep the torusapps.com credit. See NOTICE.
import pathlib
import sys
import zipfile

resource_apk, dex_dir, destination = map(pathlib.Path, sys.argv[1:])
with zipfile.ZipFile(resource_apk) as resources, zipfile.ZipFile(destination, "w") as apk:
    files = [(item.filename, resources.read(item), item.compress_type) for item in resources.infolist()]
    files.extend((item.name, item.read_bytes(), zipfile.ZIP_DEFLATED) for item in sorted(dex_dir.glob("classes*.dex")))
    if not any(name == "classes.dex" for name, _, _ in files):
        raise ValueError("No Android bytecode was generated")
    for name, content, compression in files:
        info = zipfile.ZipInfo(name, (2000, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_STORED if name == "resources.arsc" else compression
        apk.writestr(info, content)
