# -*- coding: utf-8 -*-
"""Точка входа Provenio (с 3.9.1).

Лёгкие обновления без нового exe: обновление-«патч» (архив с файлами программы) распаковывается в
<папка данных>/app/<версия>. При запуске этот модуль проверяет патч и, если он подходит, загружает код программы из него,
а не из exe. Сам этот файл патчем не заменяется — он маленький и меняется только вместе с exe.

Патч берётся, только если:
* он новее версии exe;
* собран для того же Python, тех же сторонних библиотек (DEPS) и того же протокола запуска (LAUNCHER);
* все файлы совпадают с SHA-256 из manifest.json;
* все модули стандартной библиотеки, которые он импортирует на верхнем уровне, есть в exe;
* при прошлом запуске он не упал на старте (иначе помечается «bad» и программа работает из exe).
"""
import hashlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import re
import sys

BUILD = "3.9.1"        # версия этого exe; тест сверяет с APP_VERSION
LAUNCHER = 1           # меняется, если меняется протокол патчей
DEPS = "d39685bebdf3a5e1"   # отпечаток requirements-build.txt (первые 16 знаков SHA-256); тест сверяет


def _ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3])


def data_dir():
    env = os.environ.get("PROVENIO_DATA")
    if env:
        return env
    base = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
    if os.path.isfile(os.path.join(base, "portable.txt")):
        return os.path.join(base, "ProvenioData")
    root = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(root, "Provenio")


def deps_fingerprint(path):
    lines = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.split("#", 1)[0].strip()
            if ln:
                lines.append(ln)
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]


def check_overlay(d, build=BUILD, deps=DEPS, launcher=LAUNCHER):
    """Проверить распакованный патч. Возвращает (manifest, None) или (None, причина)."""
    try:
        with open(os.path.join(d, "manifest.json"), encoding="utf-8") as f:
            m = json.load(f)
    except (OSError, ValueError):
        return None, "нет manifest.json"
    if _ver(m.get("version")) <= _ver(build):
        return None, "не новее exe"
    if m.get("launcher") != launcher:
        return None, "другой протокол запуска"
    if m.get("python") != "%d.%d" % sys.version_info[:2]:
        return None, "другая версия Python"
    if m.get("deps") != deps:
        return None, "другие сторонние библиотеки — нужно полное обновление"
    for rel, sha in (m.get("files") or {}).items():
        p = os.path.normpath(os.path.join(d, rel))
        if not p.startswith(os.path.normpath(d) + os.sep):
            return None, "недопустимый путь в манифесте"
        try:
            with open(p, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != sha:
                    return None, f"файл изменён: {rel}"
        except OSError:
            return None, f"нет файла: {rel}"
    for mod in m.get("imports") or []:
        try:
            if importlib.util.find_spec(mod) is None:
                return None, f"в exe нет модуля {mod}"
        except (ImportError, ValueError):
            return None, f"в exe нет модуля {mod}"
    return m, None


def _state_path(root):
    return os.path.join(root, "current.json")


def read_state(root):
    try:
        with open(_state_path(root), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def write_state(root, st):
    os.makedirs(root, exist_ok=True)
    tmp = _state_path(root) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False)
    os.replace(tmp, _state_path(root))


class OverlayFinder(importlib.abc.MetaPathFinder):
    """Модули верхнего уровня из папки патча важнее модулей внутри exe."""

    def __init__(self, d):
        self.d = d

    def find_spec(self, name, path=None, target=None):
        if "." in name:
            return None
        return importlib.machinery.PathFinder.find_spec(name, [self.d])


def choose_overlay(root):
    st = read_state(root)
    v = st.get("version")
    if not v or st.get("bad"):
        return None, st, "патча нет" if not v else "патч помечен как нерабочий"
    d = os.path.join(root, v)
    m, why = check_overlay(d)
    return (d if m else None), st, why


def _purge(d):
    """Выгрузить модули, загруженные из папки патча (и недогруженный provenio_ui)."""
    base = os.path.normcase(os.path.normpath(d)) + os.sep
    for k, m in list(sys.modules.items()):
        f = getattr(m, "__file__", None) or ""
        if f and os.path.normcase(os.path.normpath(f)).startswith(base):
            del sys.modules[k]
    sys.modules.pop("provenio_ui", None)


def load(root, frozen, ui="provenio_ui"):
    """Загрузить интерфейс: из патча, если он подходит, иначе из exe. Патч, упавший при загрузке, отключается."""
    os.environ["PROVENIO_BUILD"] = BUILD
    os.environ["PROVENIO_DEPS"] = DEPS
    os.environ["PROVENIO_LAUNCHER"] = str(LAUNCHER)
    os.environ["PROVENIO_OVERLAY"] = ""
    d, st, why = (None, {}, "запуск из исходников") if not frozen else choose_overlay(root)
    os.environ["PROVENIO_OVERLAY_NOTE"] = why or ""
    finder = None
    if d:
        finder = OverlayFinder(d)
        sys.meta_path.insert(0, finder)
        os.environ["PROVENIO_OVERLAY"] = st["version"]
    try:
        return importlib.import_module(ui)
    except Exception as e:   # патч не запустился — помечаем и работаем из exe
        if not finder:
            raise
        sys.meta_path.remove(finder)
        _purge(d)
        st["bad"] = True
        st["error"] = f"{type(e).__name__}: {str(e)[:300]}"
        write_state(root, st)
        os.environ["PROVENIO_OVERLAY"] = ""
        os.environ["PROVENIO_OVERLAY_NOTE"] = "патч не запустился и отключён: " + st["error"]
        return importlib.import_module(ui)


def start():
    # provenio_ui попадает в exe через --hidden-import в build.ps1: здесь он импортируется по имени,
    # чтобы версию из патча можно было подставить до загрузки.
    load(os.path.join(data_dir(), "app"), getattr(sys, "frozen", False)).main()


if __name__ == "__main__":
    start()
