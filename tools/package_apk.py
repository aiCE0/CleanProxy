#!/usr/bin/env python3
"""Add the D8 dex and the arm64 JNI library to an aapt2-linked APK."""
import os
import sys
import zipfile


def main() -> int:
    if len(sys.argv) != 5:
        print("usage: package_apk.py BASE_APK CLASSES_DEX NATIVE_SO OUTPUT_APK", file=sys.stderr)
        return 2
    base, dex, so, output = sys.argv[1:]
    tmp = output + ".tmp"
    with zipfile.ZipFile(base, "r") as zin, zipfile.ZipFile(
            tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
        for item in zin.infolist():
            if item.filename in ("classes.dex", "lib/arm64-v8a/libhev-socks5-tunnel.so"):
                continue
            zout.writestr(item, zin.read(item.filename))
        zout.write(dex, "classes.dex")
        zout.write(so, "lib/arm64-v8a/libhev-socks5-tunnel.so")
    os.replace(tmp, output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
