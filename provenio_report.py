"""3.5: протокол и отчёты.

- чек-лист по Berkeley Protocol (ООН / Беркли): что уже выполнено, считается по данным кейса;
- журнал передачи доказательств и журнал использования ИИ в отчёте;
- скрытие персональных данных в отчёте;
- отчёт в DOCX (Word) и PDF, краткий или полный;
- пошаговая презентация цепочки расследования (HTML, листается стрелками).
"""
import base64
import datetime as dt
import html
import io
import json
import os
import re
import tempfile
import zipfile

import provenio as P

# ================================================================= Berkeley Protocol
# (раздел, ключ, формулировка). Пункты с автопроверкой считаются по кейсу; остальные отмечает аналитик.
BERKELEY = [
    ("Подготовка", [
        ("goal", "Цель и вопросы расследования записаны (первый шаг цепочки)"),
        ("opsec", "Оценена цифровая безопасность: сбор идёт через прокси, VPN или Tor"),
        ("legal", "Проверены правовые основания, этика и риск для людей в материалах"),
    ]),
    ("Сбор", [
        ("hash", "У каждой сохранённой страницы есть хэш SHA-256"),
        ("shots", "Для страниц сняты скриншоты"),
        ("context", "Для источников записаны условия сбора (сеть, время, программа)"),
        ("external", "Ключевые страницы сохранены во внешних архивах"),
    ]),
    ("Хранение", [
        ("audit", "Журнал аудита цел"),
        ("integrity", "Снимки не изменялись после сохранения"),
        ("custody", "Передачи доказательств записаны в журнал передачи"),
        ("anchor", "Есть независимая отметка времени (OpenTimestamps или TSA)"),
    ]),
    ("Проверка", [
        ("corrob", "Ключевые факты подтверждены двумя и более независимыми источниками"),
        ("marked", "Источники и находки размечены: проверено, важно, отброшено"),
        ("media", "Фото и видео проверены: метаданные, погода, повторы, первое появление"),
        ("contra", "Проверены противоречия в датах"),
    ]),
    ("Анализ и отчёт", [
        ("hypotheses", "Рассмотрены альтернативные гипотезы (матрица гипотез)"),
        ("conclusion", "Выводы записаны в цепочке и опираются на источники"),
        ("ai", "Каждое использование ИИ записано и проверено человеком"),
        ("privacy", "Персональные данные посторонних людей скрыты в отчёте"),
    ]),
]


def berkeley(store, case_id):
    srcs = store.sources(case_id)
    web = [s for s in srcs if s.get("kind") == "web" and (s.get("status") or "").startswith("OK")]
    atts = store.attachments(case_id)
    chain = store.chain(case_id)
    manual = store.kv_get(case_id, "berkeley", {}) or {}
    ok_snap, bad = store.verify_snapshots(case_id)
    audit_ok, _ = store.verify_audit()
    ents = store.entities(case_id)
    ach, _ = store.ach_get(case_id)
    ai = store.ai_logs(case_id)
    marks = store.marks(case_id)
    proxy = (P.load_settings().get("proxy") or "").strip()
    auto = {
        "goal": (bool(chain), f"шагов в цепочке: {len(chain)}"),
        "opsec": (bool(proxy), "прокси настроен" if proxy else "сбор идёт напрямую — сайты видят ваш IP"),
        "hash": (bool(web) and all(s.get("sha256") for s in web), f"страниц с хэшем: {sum(1 for s in web if s.get('sha256'))} из {len(web)}"),
        "shots": (bool(web) and all(any(a["kind"] == "screenshot" for a in atts.get(s["id"], [])) for s in web),
                  f"со скриншотом: {sum(1 for s in web if any(a['kind'] == 'screenshot' for a in atts.get(s['id'], [])))} из {len(web)}"),
        "context": (bool(srcs) and all(s.get("ctx") for s in srcs), f"с условиями сбора: {sum(1 for s in srcs if s.get('ctx'))} из {len(srcs)}"),
        "external": (any(s.get("tool") in ("ext_archives", "wayback") for s in srcs)
                     or any(a["kind"] == "witness" for lst in atts.values() for a in lst), ""),
        "audit": (audit_ok, "цепочка хэшей цела" if audit_ok else "цепочка нарушена"),
        "integrity": (not bad and ok_snap > 0, f"подтверждено {ok_snap}, нарушено {len(bad)}"),
        "custody": (bool(store.custody(case_id)), f"записей: {len(store.custody(case_id))}"),
        "anchor": (bool(store.anchors(case_id)), f"якорей: {len(store.anchors(case_id))}"),
        "corrob": (any(len({P.host_of(s['url']) for s in e['sources']}) >= 2 for e in ents),
                   f"находок с 2+ источниками: {sum(1 for e in ents if len(e['sources']) >= 2)}"),
        "marked": (bool(marks), f"меток: {len(marks)}"),
        "hypotheses": (bool(ach and (ach.get("hyps") or ach.get("hypotheses"))), ""),
        "conclusion": (any(s["kind"] == "conclusion" for s in chain), ""),
        "ai": ((not ai) or all(x["reviewed"] for x in ai),
               "ИИ не использовался" if not ai else f"проверено человеком {sum(1 for x in ai if x['reviewed'])} из {len(ai)}"),
    }
    out, done, total = [], 0, 0
    for sec, items in BERKELEY:
        rows = []
        for key, text in items:
            m = manual.get(key)
            a = auto.get(key)
            if m == "na":
                state = "na"
            elif m is True or (m is None and a and a[0]):
                state = "done"
            else:
                state = "todo"
            if state != "na":
                total += 1
                done += state == "done"
            rows.append({"key": key, "text": text, "state": state, "auto": a[0] if a else None,
                         "hint": a[1] if a else "отмечается вручную", "manual": m})
        out.append({"section": sec, "items": rows})
    return {"sections": out, "done": done, "total": total, "percent": round(100 * done / total) if total else 0}


# ================================================================= разделы отчёта
def report_extras(store, case):
    e = html.escape
    b = berkeley(store, case["id"])
    mark = {"done": "✓", "todo": "—", "na": "н/п"}
    parts = [f"<h2>Berkeley Protocol: выполнено {b['done']} из {b['total']} ({b['percent']}%)</h2><table>"
             "<tr><th>Раздел</th><th>Требование</th><th>Статус</th><th>Основание</th></tr>"]
    for sec in b["sections"]:
        for it in sec["items"]:
            parts.append(f"<tr><td>{e(sec['section'])}</td><td>{e(it['text'])}</td><td>{mark[it['state']]}</td>"
                         f"<td>{e(it['hint'] if it['manual'] is None else 'отмечено аналитиком')}</td></tr>")
    parts.append("</table>")
    cus = store.custody(case["id"])
    if cus:
        parts.append("<h2>Журнал передачи доказательств</h2><table><tr><th>Когда</th><th>Кто передал</th><th>Кому</th>"
                     "<th>Что</th><th>Способ</th><th>SHA-256</th></tr>" + "".join(
                         f"<tr><td>{e(c['ts'])}</td><td>{e(c['from_who'])}</td><td>{e(c['to_who'])}</td><td>{e(c['what'])}</td>"
                         f"<td>{e(c['method'])}</td><td><code>{e(c['digest'])}</code></td></tr>" for c in cus) + "</table>")
    ai = store.ai_logs(case["id"])
    if ai:
        parts.append("<h2>Использование ИИ</h2><p><small>Хэши запроса и ответа позволяют доказать, какой текст "
                     "отправлялся модели и что она вернула.</small></p><table><tr><th>Когда</th><th>Модель</th><th>Зачем</th>"
                     "<th>Запрос (SHA-256, символов)</th><th>Ответ</th><th>Проверено человеком</th></tr>" + "".join(
                         f"<tr><td>{e(x['ts'])}</td><td>{e(x['provider'])} / {e(x['model'])}</td><td>{e(x['purpose'])}</td>"
                         f"<td><code>{e(x['prompt_sha'])}</code> · {x['prompt_chars']}</td><td><code>{e(x['output_sha'])}</code> · "
                         f"{x['output_chars']}</td><td>{'да' if x['reviewed'] else 'нет'}</td></tr>" for x in ai) + "</table>")
    import provenio_media as MD
    import provenio_analysis as AN
    parts.insert(0, AN.conclusions_html(store, case))
    parts.append(MD.media_cards_html(store, case))
    import provenio_proof as PF
    parts.append(PF.quotes_html(store, case["id"]))
    parts.append(PF.report_appendix(store, case))
    return "".join(parts)


TR = None   # 3.7: перевод отчёта на язык интерфейса (функция «разметка → разметка»), задаёт интерфейс


def _tr(markup):
    return TR(markup) if TR else markup


def full_report(store, case, redact=False):
    out = P.build_report(store, case, extra_html=report_extras(store, case))
    return _tr(redact_html(store, case["id"], out) if redact else out)


# ================================================================= скрытие персональных данных
SENSITIVE_TYPES = {"email", "phone", "person", "address", "iban", "plate", "imei", "wallet"}
_RX_EMAIL = re.compile(r"(?<![\w.+-])([\w.+-])[\w.+-]*@([\w-]+(?:\.[\w-]+)+)")
_RX_PHONE = re.compile(r"(?<![\w+])\+\d[\d\s\-()]{8,16}(\d\d)(?![\w-])")
_RX_CARD = re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}(\d{4})(?!\d)")


def mask_value(t, v):
    v = str(v)
    if t == "email" and "@" in v:
        return v[0] + "•••@" + v.split("@", 1)[1]
    if t == "person":
        return " ".join(w[0] + "." for w in v.split() if w)
    if t in ("phone", "iban", "imei", "wallet", "plate"):
        return "•" * max(0, len(v) - 2) + v[-2:]
    return "[скрыто]"


def redact_html(store, case_id, text):
    """Маскирует персональные данные в готовом отчёте: значения сущностей кейса чувствительных типов
    (email, телефон, ФИО, адрес, IBAN, номер авто, IMEI, кошелёк) и все email, телефоны, номера карт по шаблону."""
    vals = sorted({(e["type"], e["value"]) for e in store.entities(case_id) if e["type"] in SENSITIVE_TYPES},
                  key=lambda x: -len(x[1]))
    for t, v in vals:
        if len(v) >= 4:
            text = text.replace(html.escape(v), html.escape(mask_value(t, v)))
            text = text.replace(v, mask_value(t, v))
    text = _RX_EMAIL.sub(lambda m: m.group(1) + "•••@" + m.group(2), text)
    text = _RX_PHONE.sub(lambda m: "+•• ••• ••• ••" + m.group(1), text)
    text = _RX_CARD.sub(lambda m: "•••• •••• •••• " + m.group(1), text)
    return text.replace("<h1>", "<p><b>Персональные данные в этом отчёте скрыты.</b></p><h1>", 1)


# ================================================================= DOCX
def _x(s):
    return html.escape(str(s if s is not None else ""), quote=False)


class _Docx:
    def __init__(self):
        self.body = []

    def p(self, text, bold=False, size=None, color=None, space=120):
        rpr = ("<w:b/>" if bold else "") + (f'<w:color w:val="{color}"/>' if color else "") + \
              (f'<w:sz w:val="{size}"/>' if size else "")
        runs = []
        for i, line in enumerate(str(text).split("\n")):
            runs.append(("<w:r><w:br/></w:r>" if i else "") +
                        f'<w:r><w:rPr>{rpr}</w:rPr><w:t xml:space="preserve">{_x(line)}</w:t></w:r>')
        self.body.append(f'<w:p><w:pPr><w:spacing w:after="{space}"/></w:pPr>{"".join(runs)}</w:p>')

    def h(self, text, level=1):
        self.p(text, bold=True, size={1: 36, 2: 28, 3: 24}[level], space=160)

    def table(self, head, rows, widths=None):
        def cell(v, b=False):
            return (f'<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/></w:tcPr><w:p><w:r><w:rPr>{"<w:b/>" if b else ""}'
                    f'<w:sz w:val="18"/></w:rPr><w:t xml:space="preserve">{_x(v)}</w:t></w:r></w:p></w:tc>')
        brd = "".join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="999999"/>'
                      for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
        xml = (f'<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>{brd}</w:tblBorders></w:tblPr>'
               + "<w:tr>" + "".join(cell(h, True) for h in head) + "</w:tr>"
               + "".join("<w:tr>" + "".join(cell(v) for v in r) + "</w:tr>" for r in rows) + "</w:tbl>")
        self.body.append(xml)
        self.p("", space=60)

    def bytes(self, title):
        doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
               + "".join(self.body) +
               '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1000" w:bottom="1134" '
               'w:left="1200" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr></w:body></w:document>')
        doc = _tr(doc)
        styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                  '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults>'
                  '<w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri" w:eastAsia="Calibri"/>'
                  '<w:sz w:val="21"/><w:lang w:val="ru-RU"/></w:rPr></w:rPrDefault></w:docDefaults></w:styles>')
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties '
                'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
                'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                f'<dc:title>{_x(title)}</dc:title><dc:creator>Provenio</dc:creator>'
                f'<dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created></cp:coreProperties>')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml",
                       '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                       '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                       '<Default Extension="xml" ContentType="application/xml"/>'
                       '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                       '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
                       '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>')
            z.writestr("_rels/.rels",
                       '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                       '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                       '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>')
            z.writestr("word/_rels/document.xml.rels",
                       '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                       '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
            z.writestr("word/document.xml", doc)
            z.writestr("word/styles.xml", styles)
            z.writestr("docProps/core.xml", core)
        return buf.getvalue()


def build_docx(store, case, brief=False, redact=False):
    """Отчёт в Word: краткая справка (выводы, цепочка, главные находки) или полный (плюс все источники,
    Berkeley Protocol, передачи и ИИ)."""
    cid = case["id"]
    ents = sorted(store.entities(cid), key=lambda x: -x["confidence"])
    srcs = store.sources(cid)
    chain = store.chain(cid)
    d = _Docx()
    d.h(("Справка" if brief else "Отчёт") + f": {case['name']}")
    d.p(f"Создан {P.now_iso()} в Provenio {P.APP_VERSION}. Кейс открыт {case['created']}.", color="555555")
    ok, bad = store.verify_snapshots(cid)
    audit_ok, _ = store.verify_audit()
    d.p(f"Целостность: снимков подтверждено {ok}, нарушено {len(bad)}; журнал аудита "
        f"{'цел' if audit_ok else 'нарушен'}.")
    concl = [s for s in chain if s["kind"] == "conclusion"]
    if concl:
        d.h("Выводы", 2)
        for s in concl:
            d.p("• " + s["title"] + (f"\n{s['note']}" if s.get("note") else ""))
    if chain:
        d.h("Цепочка расследования", 2)
        d.table(["#", "Шаг", "Что", "Пояснение", "Когда"],
                [(i + 1, P._CHAIN_LABEL.get(s["kind"], s["kind"]), s["title"], s.get("note") or "", s["created"])
                 for i, s in enumerate(chain)])
    d.h("Главные находки" if brief else "Находки и достоверность", 2)
    d.table(["Тип", "Значение", "Достоверность", "Источники"],
            [(e["type"], e["value"], f"{e['confidence']}%", ", ".join("#" + str(s["id"]) for s in e["sources"]))
             for e in (ents[:25] if brief else ents)])
    if not brief:
        d.h("Источники", 2)
        d.table(["#", "Адрес", "Получен", "Статус", "Надёжность", "SHA-256"],
                [(s["id"], s["url"], s["fetched"], s["status"], f"{s['reliability']}/5", s["sha256"]) for s in srcs])
        b = berkeley(store, cid)
        d.h(f"Berkeley Protocol: {b['done']} из {b['total']}", 2)
        d.table(["Раздел", "Требование", "Статус"],
                [(sec["section"], it["text"], {"done": "выполнено", "todo": "не выполнено", "na": "не применимо"}[it["state"]])
                 for sec in b["sections"] for it in sec["items"]])
        cus = store.custody(cid)
        if cus:
            d.h("Журнал передачи", 2)
            d.table(["Когда", "Кто", "Кому", "Что", "Способ", "SHA-256"],
                    [(c["ts"], c["from_who"], c["to_who"], c["what"], c["method"], c["digest"]) for c in cus])
        ai = store.ai_logs(cid)
        if ai:
            d.h("Использование ИИ", 2)
            d.table(["Когда", "Модель", "Зачем", "Проверено"],
                    [(x["ts"], f"{x['provider']}/{x['model']}", x["purpose"], "да" if x["reviewed"] else "нет") for x in ai])
    d.p("Достоверность — вспомогательная оценка по числу независимых доменов и надёжности источников. "
        "Проверяйте факты по сохранённым копиям.", color="777777")
    if redact:
        for i, part in enumerate(d.body):
            d.body[i] = redact_html(store, cid, part).replace("<p><b>Персональные данные в этом отчёте скрыты.</b></p>", "")
    store.audit("report_exported", f"{case['name']} docx{' brief' if brief else ''}{' redacted' if redact else ''}")
    return d.bytes(case["name"])


def build_pdf(store, case, redact=False):
    """PDF из HTML-отчёта через браузер (Edge/Chrome) без окна."""
    import provenio_plus as X
    import provenio_preserve as PR
    exe = X.find_browser()
    if not exe:
        raise FileNotFoundError("Для PDF нужен Microsoft Edge или Google Chrome")
    page = full_report(store, case, redact)
    fd, path = tempfile.mkstemp(suffix=".html", prefix="provenio_rep_")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(page)
    try:
        items = PR.capture_full("file:///" + path.replace("\\", "/"), exe, pdf=True, shot=False)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    pdf = next((b for k, b, e, n in items if k == "pdf"), None)
    if not pdf:
        raise RuntimeError("Браузер не вернул PDF")
    store.audit("report_exported", f"{case['name']} pdf{' redacted' if redact else ''}")
    return pdf


# ================================================================= презентация цепочки
def build_slides(store, case, redact=False):
    """Цепочка расследования как пошаговая презентация: один шаг — один слайд, со скриншотом источника."""
    cid = case["id"]
    chain = store.chain(cid)
    if not chain:
        raise ValueError("Цепочка пуста — добавьте шаги на вкладке «Цепочка»")
    srcs = {s["id"]: s for s in store.sources(cid)}
    atts = store.attachments(cid)
    ents = {e["id"]: e for e in store.entities(cid)}
    e = html.escape
    slides = [f'<section><div class="k">Кейс</div><h1>{e(case["name"])}</h1><p class="m">Шагов: {len(chain)} · '
              f'{e(P.now_iso())} · Provenio {e(P.APP_VERSION)}</p></section>']
    for i, s in enumerate(chain):
        img, extra = "", ""
        ref = str(s.get("ref") or "")
        if s["kind"] == "source" and ref.isdigit() and int(ref) in srcs:
            src = srcs[int(ref)]
            extra = f'<p class="m">{e(src["url"])}<br>архивировано {e(src["fetched"])} · SHA-256 {e(src["sha256"][:16])}…</p>'
            shot = next((a for a in atts.get(src["id"], []) if a["kind"] in ("redacted", "screenshot")), None)
            if shot:
                try:
                    with open(os.path.join(store.snap_dir, shot["file"]), "rb") as f:
                        data = f.read()
                    if len(data) < 6_000_000:
                        img = f'<img src="data:image/png;base64,{base64.b64encode(data).decode()}" alt="">'
                except OSError:
                    pass
        elif s["kind"] == "entity" and ref.isdigit() and int(ref) in ents:
            en = ents[int(ref)]
            extra = f'<p class="m">{e(en["type"])} · достоверность {en["confidence"]}% · источников {len(en["sources"])}</p>'
        note = "<p>" + e(s["note"]) + "</p>" if s.get("note") else ""
        slides.append(f'<section><div class="k">Шаг {i + 1} из {len(chain)} · {e(P._CHAIN_LABEL.get(s["kind"], s["kind"]))}</div>'
                      f'<h2>{e(s["title"])}</h2>{note}{extra}{img}</section>')
    page = f"""<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(case['name'])} — цепочка</title><style>
html,body{{margin:0;height:100%;background:#0b0b0c;color:#ededed;font:18px/1.5 system-ui,"Segoe UI",sans-serif}}
section{{display:none;box-sizing:border-box;height:100%;padding:7vh 9vw;overflow:auto}}section.on{{display:block}}
h1{{font-size:44px;margin:.2em 0}}h2{{font-size:30px;margin:.3em 0;max-width:30em}}p{{max-width:46em;color:#cfcfcf}}
.k{{font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:#8a8a8a}}.m{{font-size:14px;color:#8a8a8a;word-break:break-all}}
img{{display:block;max-width:100%;max-height:58vh;margin-top:18px;border:1px solid #2a2a2a}}
#bar{{position:fixed;left:0;bottom:0;height:3px;background:#ededed;transition:width .2s}}
#nav{{position:fixed;right:18px;bottom:14px;font-size:13px;color:#8a8a8a}}button{{background:none;border:1px solid #333;color:#ededed;padding:4px 10px;margin-left:6px;cursor:pointer}}
@media print{{section{{display:block;height:auto;page-break-after:always}}#bar,#nav{{display:none}}}}</style>
{''.join(slides)}<div id="bar"></div><div id="nav"><span id="pg"></span><button id="pv" aria-label="Назад">←</button><button id="nx" aria-label="Вперёд">→</button></div>
<script>const S=[...document.querySelectorAll("section")];let i=0;
function go(n){{i=Math.max(0,Math.min(S.length-1,n));S.forEach((s,k)=>s.classList.toggle("on",k===i));
document.getElementById("bar").style.width=(100*(i+1)/S.length)+"%";document.getElementById("pg").textContent=(i+1)+" / "+S.length}}
addEventListener("keydown",e=>{{if(["ArrowRight","PageDown"," "].includes(e.key))go(i+1);if(["ArrowLeft","PageUp"].includes(e.key))go(i-1);if(e.key==="Home")go(0);if(e.key==="End")go(S.length-1)}});
document.getElementById("nx").onclick=()=>go(i+1);document.getElementById("pv").onclick=()=>go(i-1);go(0)</script></html>"""
    if redact:
        page = redact_html(store, cid, page).replace("<p><b>Персональные данные в этом отчёте скрыты.</b></p>", "")
    store.audit("slides_exported", case["name"])
    return _tr(page).encode("utf-8")
