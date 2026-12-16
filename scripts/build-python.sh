#!/bin/bash
set -euo pipefail
# Build-time CPython only. The installed app never searches PATH for Python.
dest="$1"
identity="$2"
sign=(codesign --force --options runtime --sign "$identity" "${@:4}")
team="${3:-local}"
timestamp="${4:-}"
sign_component() {
    local component="$1" reuse
    shift
    if [[ "$timestamp" == --timestamp ]]; then
        reuse=$(python3 -B scripts/python_cache.py "$dest" "$identity" "$team" "$component")
        if [[ "$reuse" == hit ]]; then
            echo "复用已验签组件 ${component##*/}"
            return
        fi
    fi
    "${sign[@]}" "$@" "$component"
}
prefix="${KMS_PYTHON_ROOT:-/Library/Frameworks/Python.framework/Versions/3.14}"
stdlib="$prefix/lib/python3.14"
mkdir -p "$dest/Frameworks" "$dest/Helpers" "$dest/Resources"
cp "$stdlib/LICENSE.txt" "$dest/Resources/Python-LICENSE.txt"
"$prefix/bin/python3.14" -I -S - "$stdlib" "$dest/Resources/python.zip" <<'PY'
# Package only the stdlib code loaded by our SDK on this CPython build.
import ast, base64, encodings.ascii, encodings.latin_1, encodings.utf_8
import hashlib, hmac, json, math, struct, sys, warnings
sources = {m.__file__ for m in list(sys.modules.values())
           if (getattr(m, "__file__", None) or "").endswith(".py")}
from pathlib import Path
import zipfile
root = Path(sys.argv[1]).resolve()
files = {str(Path(p).resolve().relative_to(root)): Path(p) for p in sources}
files["kms_runner.py"] = Path("macos/Runner/kms_runner.py")
with zipfile.ZipFile(sys.argv[2], "w", compression=zipfile.ZIP_STORED) as z:
    for name, path in sorted(files.items()):
        z.writestr(zipfile.ZipInfo(name), path.read_bytes())
PY
digest=$(shasum -a 256 "$dest/Resources/python.zip" | cut -d' ' -f1)
lib="$dest/Frameworks/libkms-python.dylib"
cp "$prefix/Python" "$lib"
install_name_tool -id '@executable_path/../Frameworks/libkms-python.dylib' "$lib"
sign_component "$lib"
for name in _json _sha1 _sha2 _sha3 _blake2 _md5 _hmac binascii _struct math; do
    cp "$stdlib/lib-dynload/$name".cpython-314-darwin.so "$dest/Frameworks/$name.so"
    sign_component "$dest/Frameworks/$name.so"
done
clang -mmacosx-version-min=13.0 -O2 -Wno-deprecated-declarations -I"$prefix/include/python3.14" \
    -DKMS_LIBRARY_HASH="\"$digest\"" macos/Runner/runner.c "$lib" -o "$dest/Helpers/kms-python"
sign_component "$dest/Helpers/kms-python" --identifier "dev.machms.$team.python"
