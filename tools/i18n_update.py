"""Обновление словарей интерфейса Provenio (assets/i18n/<lang>.json).

Интерфейс пишется по-русски. Скрипт собирает русские строки из страницы (provenio_ui.PAGE) и из модулей
provenio*.py, переводит недостающие машинным переводом и собирает словари «русская строка → перевод».
Ручные правки лежат в tools/i18n/over_<lang>.json и всегда важнее машинного перевода.

    python tools/i18n_update.py                 # только пересобрать словари из кэша
    python tools/i18n_update.py --translate en  # дописать перевод недостающих строк (en, es, …; all — все)

Переводчик — публичный translate.googleapis.com; уходят только строки интерфейса, данные кейсов — нет.
Кэш машинного перевода — tools/i18n/mt_<lang>.json (не коммитится); если его нет, кэшем служит готовый словарь.
"""
import glob
import json
import os
import random
import re
import sys
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(ROOT, "tools", "i18n")
OUT = os.path.join(ROOT, "assets", "i18n")
sys.path.insert(0, ROOT)

CY = re.compile(r"[А-Яа-яЁё]")
# Должна совпадать с RUN в странице (provenio_ui.py): по этим «прогонам» переводится текст с числами внутри.
RUN = re.compile(r"[А-Яа-яЁё][А-Яа-яЁё ,;«»()\-–—]*[А-Яа-яЁё»)]|[А-Яа-яЁё]")
WS = re.compile(r"\s+")
CASED = {"en", "es", "pt", "fr", "de", "it", "tr", "uk", "kk", "uz"}


def collect():
    import provenio_ui as U
    keys = set()

    def add(frag):
        k = WS.sub(" ", frag).strip()
        if not CY.search(k) or len(k) > 400:
            return
        if re.search(r"[{}<`$\\]|=>|\bfunction\b|\bconst\b", k) or k.startswith(("/*", "//", "#", "*", ">")) or '">' in k:
            return
        keys.add(k)
        keys.update(RUN.findall(k))

    page = U.PAGE        # комментарии не вырезаем: «image/*» в атрибутах сбивает такой разбор
    for m in re.finditer(r'(?:placeholder|title|aria-label)="([^"]*)"', page):
        for q in re.split(r"\$\{|\}", m.group(1)):
            add(q)
    for p in re.split(r"\$\{|\}|<[^<>]*>|[`\"\n]|\\n|'", page):
        add(p)
    # абзацы, перенесённые в исходнике на несколько строк, на странице — один текстовый узел
    for p in re.split(r"\$\{|\}|<[^<>]*>|[`\"]|\\n|'", page):
        if "\n" in p.strip() and not re.search(r"[;=(){}]\s*\n|\n\s*[.;=)}]", p):
            add(p)
    for f in sorted(glob.glob(os.path.join(ROOT, "provenio*.py"))):
        s = open(f, encoding="utf-8").read()
        if f.endswith("provenio_ui.py"):
            s = s.split('PAGE = r"""')[0]
        s = re.sub(r'"""[\s\S]*?"""', " ", s)
        s = re.sub(r"(?m)^\s*#.*$", " ", s)
        for m in re.finditer(r'(?<![A-Za-z])[rbf]{0,2}"([^"\n]*[А-Яа-яЁё][^"\n]*)"|'
                             r"(?<![A-Za-z])[rbf]{0,2}'([^'\n]*[А-Яа-яЁё][^'\n]*)'", s):
            for p in re.split(r"\{[^{}]*\}|<[^<>]*>|\\n", m.group(1) or m.group(2)):
                add(p)
    return sorted(keys)


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _gtx(lines, lang, src="ru"):
    data = urllib.parse.urlencode({"q": "\n".join(lines)}).encode()
    url = "https://translate.googleapis.com/translate_a/single?client=gtx&sl=%s&tl=%s&dt=t" % (src, {"zh": "zh-CN"}.get(lang, lang))
    for att in range(12):
        try:
            req = urllib.request.Request(url, data=data, headers={"User-Agent": "Mozilla/5.0",
                                                                   "Content-Type": "application/x-www-form-urlencoded;charset=utf-8"})
            r = json.loads(urllib.request.urlopen(req, timeout=40).read().decode("utf-8"))
            return "".join(seg[0] for seg in r[0] if seg and seg[0]).split("\n")
        except Exception as e:  # noqa: BLE001 — сеть/лимиты: ждём и повторяем
            print("  повтор", att, e, flush=True)
            time.sleep(min(300, 30 * (att + 1)))
    raise SystemExit("переводчик не отвечает")


def _batch(lines, lang, src="ru"):
    res = _gtx(lines, lang, src)
    if len(res) == len(lines):
        return res
    if len(lines) == 1:
        return [" ".join(res)]
    h = len(lines) // 2
    return _batch(lines[:h], lang, src) + _batch(lines[h:], lang, src)


def translate(keys, lang):
    path = os.path.join(WORK, "mt_%s.json" % lang)
    os.makedirs(WORK, exist_ok=True)
    cache = _load(path) or _load(os.path.join(OUT, lang + ".json"))
    todo = [k for k in keys if k not in cache]
    i = 0
    while i < len(todo):
        chunk, size = [], 0
        while i < len(todo) and size + len(todo[i]) < 3800 and len(chunk) < 120:
            chunk.append(todo[i])
            size += len(todo[i]) + 1
            i += 1
        for k, v in zip(chunk, _batch(chunk, lang)):
            cache[k] = v.strip()
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=0, sort_keys=True)
        print(lang, len(cache), "/", len(keys), flush=True)
        time.sleep(2.5 + 2 * random.random())
    # Ручные правки английского — источник для правок остальных языков (с английского переводится точнее).
    if lang != "en":
        en_over = _load(os.path.join(WORK, "over_en.json"))
        op = os.path.join(WORK, "over_%s.json" % lang)
        over = _load(op)
        miss = [k for k in en_over if k not in over]
        for j in range(0, len(miss), 80):
            part = miss[j:j + 80]
            for k, v in zip(part, _batch([en_over[k] for k in part], lang, "en")):
                over[k] = v.strip()
        if miss:
            with open(op, "w", encoding="utf-8") as f:
                json.dump(over, f, ensure_ascii=False, indent=0, sort_keys=True)


def _fix(k, v, lang):
    v = v.strip()
    if not v:
        return None
    if lang in CASED and k[:1].isalpha() and v[:1].isalpha():
        v = (v[0].lower() if k[0].islower() else v[0].upper()) + v[1:]
    if not k.endswith((".", "!", "?", "…")) and v.endswith(".") and not v.endswith(".."):
        v = v[:-1]
    return v


def build(keys, lang):
    mt = _load(os.path.join(WORK, "mt_%s.json" % lang)) or _load(os.path.join(OUT, lang + ".json"))
    over = _load(os.path.join(WORK, "over_%s.json" % lang))
    ks = set(keys)
    out = {}
    for k in ks:
        v = over.get(k) or (_fix(k, mt[k], lang) if k in mt else None)
        if v and v != k:
            out[k] = v
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, lang + ".json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return len(out)


def main():
    import provenio_ui as U
    langs = [c for c, _ in U.LANGS if c != "ru"]
    keys = collect()
    print("строк интерфейса:", len(keys))
    if "--translate" in sys.argv:
        want = sys.argv[sys.argv.index("--translate") + 1:]
        for lang in (langs if not want or want == ["all"] else want):
            translate(keys, lang)
    for lang in langs:
        if os.path.exists(os.path.join(WORK, "mt_%s.json" % lang)) or os.path.exists(os.path.join(OUT, lang + ".json")):
            print(lang, build(keys, lang), "строк в словаре")


if __name__ == "__main__":
    main()
