"""Сборка лёгкого обновления Provenio: out/Provenio-<версия>-patch.zip.

В архиве — файлы программы (provenio*.py и данные, которые exe берёт из папки ресурсов) и manifest.json:
версия, Python, отпечаток сторонних библиотек, протокол запуска, SHA-256 каждого файла и список модулей,
которые код импортирует на верхнем уровне. Установленная программа скачивает архив вместо нового exe,
сверяет его с SHA256SUMS.txt, а при каждом запуске — каждый файл с манифестом.

    python tools/make_patch.py            # → out/Provenio-<версия>-patch.zip
"""
import ast
import glob
import hashlib
import json
import os
import re
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
DATA = ["provenio_sites.json", "assets/world-110m.json", "assets/provenio.png"] + \
       [os.path.relpath(p, ROOT).replace("\\", "/") for p in sorted(glob.glob(os.path.join(ROOT, "assets", "i18n", "*.json")))] + \
       [os.path.relpath(p, ROOT).replace("\\", "/") for p in sorted(glob.glob(os.path.join(ROOT, "legal", "*")))]


def code_files():
    return sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "provenio*.py")) if not p.endswith("provenio_launch.py"))


def top_imports(src, own):
    """Модули, которые импортируются при загрузке файла (не внутри функций и не в try)."""
    out = set()
    for node in ast.parse(src).body:
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            names = [node.module]
        for n in names:
            top = n.split(".")[0]
            if top not in own:
                out.add(top)
    return out


def build(out_dir=None):
    import provenio as P
    import provenio_launch as L
    out_dir = out_dir or os.path.join(ROOT, "out")
    os.makedirs(out_dir, exist_ok=True)
    own = {f[:-3] for f in code_files()} | {"provenio_launch"}
    files, imports = {}, set()
    for f in code_files():
        data = open(os.path.join(ROOT, f), "rb").read()
        files[f] = data
        imports |= top_imports(data.decode("utf-8"), own)
    for rel in DATA:
        p = os.path.join(ROOT, rel)
        if os.path.isfile(p):
            files[rel] = open(p, "rb").read()
    manifest = {"version": P.APP_VERSION, "launcher": L.LAUNCHER, "python": "%d.%d" % sys.version_info[:2],
                "deps": L.deps_fingerprint(os.path.join(ROOT, "requirements-build.txt")),
                "imports": sorted(imports), "files": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}}
    if manifest["deps"] != L.DEPS:
        raise SystemExit("requirements-build.txt изменился: обновите DEPS в provenio_launch.py (нужно полное обновление exe)")
    path = os.path.join(out_dir, f"Provenio-{P.APP_VERSION}-patch.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=1))
        for k, v in sorted(files.items()):
            z.writestr(k, v)
    return path, manifest


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(errors="replace")   # консоль CI — cp1252
    except (AttributeError, ValueError):
        pass
    p, m = build()
    print(p, os.path.getsize(p), "bytes,", len(m["files"]), "files")
