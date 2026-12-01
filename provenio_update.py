# -*- coding: utf-8 -*-
"""Лёгкие обновления Provenio: установка, проверка совместимости, откат и перезапуск.

Патч — Provenio-<версия>-patch.zip из релиза на GitHub. Его SHA-256 сверяется с SHA256SUMS.txt того же релиза,
каждый файл внутри — с manifest.json. Распаковывается только то, что перечислено в манифесте, и только внутрь
<папка данных>/app/<версия>. Сам exe не меняется: при следующем запуске provenio_launch.py берёт код из патча.
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile

import provenio as P

SAFE = __import__("re").compile(r"^[A-Za-z0-9_\-./]+$")


def app_root(data_dir=None):
    return os.path.join(data_dir or P.DATA_DIR, "app")


def runtime():
    """Что умеет текущий exe. Пусто, если программа запущена не через provenio_launch (старый exe или исходники)."""
    b = os.environ.get("PROVENIO_BUILD", "")
    return {"build": b, "deps": os.environ.get("PROVENIO_DEPS", ""), "launcher": os.environ.get("PROVENIO_LAUNCHER", ""),
            "overlay": os.environ.get("PROVENIO_OVERLAY", ""), "note": os.environ.get("PROVENIO_OVERLAY_NOTE", ""),
            "python": "%d.%d" % sys.version_info[:2], "frozen": bool(P.FROZEN), "patchable": bool(P.FROZEN and b)}


def compatible(manifest, rt=None):
    rt = rt or runtime()
    if not rt["patchable"]:
        return False, "эта сборка ещё не умеет лёгкие обновления — нужно один раз обновиться целиком"
    if str(manifest.get("launcher")) != rt["launcher"]:
        return False, "изменился протокол запуска — нужно полное обновление"
    if manifest.get("python") != rt["python"]:
        return False, "новая версия собрана на другом Python — нужно полное обновление"
    if manifest.get("deps") != rt["deps"]:
        return False, "изменились сторонние библиотеки — нужно полное обновление"
    return True, ""


def read_manifest(zbytes):
    with zipfile.ZipFile(io.BytesIO(zbytes)) as z:
        return json.loads(z.read("manifest.json").decode("utf-8"))


def install(zbytes, data_dir=None, rt=None):
    """Распаковать и проверить патч. Возвращает манифест. Старый патч остаётся до успешной установки нового."""
    try:
        return _install(zbytes, data_dir, rt)
    except (zipfile.BadZipFile, KeyError, UnicodeDecodeError) as e:
        raise ValueError(f"Архив обновления повреждён ({type(e).__name__})") from e


def _install(zbytes, data_dir=None, rt=None):
    import provenio_launch as L
    rt = rt or runtime()
    with zipfile.ZipFile(io.BytesIO(zbytes)) as z:
        m = json.loads(z.read("manifest.json").decode("utf-8"))
        ok, why = compatible(m, rt)
        if not ok:
            raise ValueError(why)
        v = str(m.get("version") or "")
        if not SAFE.match(v) or ".." in v:
            raise ValueError("Некорректная версия в манифесте")
        names = set(z.namelist()) - {"manifest.json"}
        files = m.get("files") or {}
        if names != set(files):
            raise ValueError("Состав архива не совпадает с манифестом")
        root = app_root(data_dir)
        tmp = os.path.join(root, v + ".tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp)
        try:
            for rel, sha in files.items():
                if not SAFE.match(rel) or rel.startswith("/") or ".." in rel.split("/"):
                    raise ValueError(f"Недопустимое имя файла: {rel}")
                data = z.read(rel)
                if hashlib.sha256(data).hexdigest() != sha:
                    raise ValueError(f"Контрольная сумма не совпала: {rel}")
                dst = os.path.join(tmp, *rel.split("/"))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "wb") as f:
                    f.write(data)
            with open(os.path.join(tmp, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump(m, f, ensure_ascii=False, indent=1)
            good, why = L.check_overlay(tmp, build=rt["build"], deps=rt["deps"], launcher=int(rt["launcher"]))
            if not good:
                raise ValueError("Патч не прошёл проверку: " + why)
        except Exception:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        final = os.path.join(root, v)
        shutil.rmtree(final, ignore_errors=True)
        os.replace(tmp, final)
        prev = L.read_state(root).get("version")
        L.write_state(root, {"version": v, "previous": prev, "sha256": hashlib.sha256(zbytes).hexdigest()})
        for old in os.listdir(root):          # держим текущий и предыдущий, остальные удаляем
            p = os.path.join(root, old)
            if os.path.isdir(p) and old not in (v, prev):
                shutil.rmtree(p, ignore_errors=True)
    return m


def rollback(data_dir=None):
    """Отключить лёгкое обновление: при следующем запуске — код из exe (или предыдущий патч, если он был)."""
    import provenio_launch as L
    root = app_root(data_dir)
    st = L.read_state(root)
    prev = st.get("previous")
    if prev and os.path.isdir(os.path.join(root, prev)) and L.check_overlay(os.path.join(root, prev))[0]:
        L.write_state(root, {"version": prev})
        return {"to": prev}
    L.write_state(root, {})
    return {"to": runtime()["build"] or "версия exe"}


def restart():
    """Перезапустить программу: новый процесс стартует через несколько секунд, когда этот закроется."""
    exe = sys.executable
    if os.name == "nt":
        # строкой, а не списком: при списке Python экранирует кавычки как \", а cmd так не понимает
        subprocess.Popen(f'cmd /d /c ping -n 4 127.0.0.1 >nul & start "" "{exe}"',
                         creationflags=0x00000008 | 0x08000000, close_fds=True)
    else:
        subprocess.Popen(["sh", "-c", f'sleep 3; "{exe}" &'], close_fds=True)
