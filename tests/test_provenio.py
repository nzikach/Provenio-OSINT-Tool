# -*- coding: utf-8 -*-
"""Офлайн-тесты Provenio (сеть не нужна). Запуск: python -m unittest discover -s tests"""
import base64
import io
import hashlib
import json
import os
import struct
import sys
import re
import sqlite3
import tempfile
import time
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["PROVENIO_DATA"] = tempfile.mkdtemp(prefix="provenio_test_")

import provenio as P            # noqa: E402
import provenio_tools as T      # noqa: E402
import provenio_osint as O      # noqa: E402
import provenio_plus as X       # noqa: E402


def new_store():
    d = tempfile.mkdtemp(prefix="pv_store_")
    return P.Store(os.path.join(d, "t.db"), os.path.join(d, "snaps"))


class CoreTests(unittest.TestCase):
    def test_entities_from_html(self):
        html = """<html><title>T</title><body>mail me: a.b@example.org, +7 (912) 345-67-89, 8.8.8.8
        <a href="https://github.com/someone">gh</a><a href="https://other.net/x">x</a></body></html>"""
        ents, title = P.extract_entities(html, "https://example.com/page")
        self.assertEqual(title, "T")
        for e in [("email", "a.b@example.org"), ("phone", "+79123456789"), ("ip", "8.8.8.8"),
                  ("account", "github:someone"), ("domain", "other.net"), ("domain", "example.com")]:
            self.assertIn(e, ents)

    def test_entities_from_tool_data(self):
        data = {"a": ["93.184.216.34", "sub.example.com", "file.js"], "url": "https://www.shodan.io/x",
                "c": "contact: admin@example.com", "p": "+79123456789", "priv": "10.0.0.1"}
        ents = P.extract_entities_data(data)
        self.assertIn(("ip", "93.184.216.34"), ents)
        self.assertIn(("domain", "sub.example.com"), ents)
        self.assertIn(("email", "admin@example.com"), ents)
        self.assertIn(("phone", "+79123456789"), ents)
        self.assertNotIn(("domain", "file.js"), ents)
        self.assertNotIn(("ip", "10.0.0.1"), ents)
        self.assertFalse(any(v == "shodan.io" for _, v in ents))

    def test_confidence(self):
        one = [{"url": "https://a.com", "final_url": "", "reliability": 3}]
        two = one + [{"url": "https://b.com", "final_url": "", "reliability": 5}]
        self.assertLess(P.confidence(one), P.confidence(two))
        self.assertEqual(P.confidence(one), P.confidence(one * 3))   # один домен — один голос

    def test_audit_chain_detects_tampering(self):
        s = new_store()
        s.add_case("c1")
        s.audit("x", "y")
        self.assertTrue(s.verify_audit()[0])
        s.db.execute("UPDATE audit SET detail=? WHERE action=?", ("подмена", "x"))
        self.assertFalse(s.verify_audit()[0])

    def test_tool_result_evidence_and_verify(self):
        s = new_store()
        cid = s.add_case("кейс")
        sid, n = s.add_tool_result(cid, "dns", "example.com",
                                   {"records": {"A": ["93.184.216.34"]}, "created": "2020-01-02T03:04:05Z"},
                                   pivot=("domain", "example.com"))
        self.assertGreaterEqual(n, 2)
        self.assertEqual(s.source(sid)["kind"], "tool")
        self.assertEqual(s.verify_snapshots(cid), (1, []))
        tl = s.timeline(cid)
        self.assertTrue(any(e["date"].startswith("2020-01-02") for e in tl))
        data, mh = P.build_evidence_zip(s, s.case(cid))
        r = P.verify_evidence_zip(data)
        self.assertEqual(r["verdict"], "целостность подтверждена")
        # подменяем снимок внутри архива -> нарушение
        zin = zipfile.ZipFile(io.BytesIO(data))
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            for n_ in zin.namelist():
                b = zin.read(n_)
                if n_.startswith("snapshots/"):
                    b = b.replace(b"93.184.216.34", b"1.2.3.4")
                z.writestr(n_, b)
        self.assertEqual(P.verify_evidence_zip(out.getvalue())["verdict"], "ОБНАРУЖЕНЫ НАРУШЕНИЯ")

    def test_delete_source_cleans_orphans(self):
        s = new_store()
        cid = s.add_case("c")
        sid, _ = s.add_tool_result(cid, "x", "q", {"e": "only@here.com"})
        self.assertEqual(len(s.entities(cid)), 1)
        s.delete_source(sid)
        self.assertEqual(len(s.entities(cid)), 0)

    def test_diff(self):
        d = P.diff_lines(["a", "b", "c"], ["a", "x", "c"])
        self.assertEqual((d["added"], d["removed"]), (1, 1))

    def test_parse_date(self):
        self.assertEqual(P.parse_date("2021-03-04T05:06:07Z"), "2021-03-04 05:06")
        self.assertEqual(P.parse_date("20200101120000"), "2020-01-01 12:00")
        self.assertEqual(P.parse_date("Jan  5 12:00:00 2025 GMT"), "2025-01-05 12:00")
        self.assertIsNone(P.parse_date("не дата"))

    def test_versions_match(self):
        """Версия в exe (свойства файла) и в коде — одна."""
        vi = open(os.path.join(ROOT, "assets", "version_info.txt"), encoding="utf-8").read()
        self.assertIn(f"'{P.APP_VERSION}'", vi)
        self.assertIn("(" + ", ".join(P.APP_VERSION.split(".")) + ", 0)", vi)

    def test_settings_roundtrip(self):
        P.save_settings({"proxy": "http://127.0.0.1:8080", "keys": {"shodan": "secret123"}})
        s = P.load_settings()
        self.assertEqual(s["keys"]["shodan"], "secret123")
        raw = open(P.SETTINGS_PATH, encoding="utf-8").read()
        if os.name == "nt":
            self.assertNotIn("secret123", raw)   # на Windows ключи зашифрованы DPAPI
        T.configure(P.save_settings({"proxy": "", "keys": {}}))


class ToolTests(unittest.TestCase):
    def test_permutations(self):
        p = O.domain_permutations("example.com")
        self.assertIn("exmple.com", p)
        self.assertIn("example.net", p)
        self.assertIn("examp1e.com", p)
        self.assertNotIn("example.com", p)

    def test_ioc_extract_refang(self):
        r = O.ioc_extract("hxxp://evil[.]com/a 1.2.3.4 CVE-2021-44228 "
                          "d41d8cd98f00b204e9800998ecf8427e x[@]evil[.]com")
        i = r["iocs"]
        self.assertIn("http://evil.com/a", i["url"])
        self.assertIn("1.2.3.4", i["ipv4"])
        self.assertIn("CVE-2021-44228", i["cve"])
        self.assertIn("x@evil.com", i["email"])
        self.assertEqual(O.ioc_extract("a.com", "defang")["result"], "a[.]com")

    def test_secret_scan_masks(self):
        r = O.scan_text("key = 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ab'\nAKIAIOSFODNN7EXAMPLE")
        types = {f["type"] for f in r}
        self.assertIn("GitHub Token", types)
        self.assertIn("AWS Access Key ID", types)
        self.assertTrue(all("ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ" not in f["value"] for f in r))

    def test_exif_gps(self):
        # минимальный TIFF/EXIF с GPS-блоком: 55°45'0"N 37°37'0"E
        def rat(n, d=1):
            return struct.pack("<II", n, d)
        entries_gps = [(1, 2, 2, b"N\0\0\0"), (2, 5, 3, None), (3, 2, 2, b"E\0\0\0"), (4, 5, 3, None)]
        base = 8
        ifd0 = struct.pack("<H", 1) + struct.pack("<HHII", 0x8825, 4, 1, base + 2 + 12 + 4) + struct.pack("<I", 0)
        gps_off = base + len(ifd0)
        data_off = gps_off + 2 + 12 * len(entries_gps) + 4
        gps, blob = struct.pack("<H", len(entries_gps)), b""
        for tag, typ, cnt, val in entries_gps:
            if val is None:
                vals = rat(55) + rat(45) + rat(0) if tag == 2 else rat(37) + rat(37) + rat(0)
                gps += struct.pack("<HHII", tag, typ, cnt, data_off + len(blob))
                blob += vals
            else:
                gps += struct.pack("<HHI", tag, typ, cnt) + val
        gps += struct.pack("<I", 0)
        tiff = b"II*\0" + struct.pack("<I", 8) + ifd0 + gps + blob
        meta = O.parse_tiff(tiff)
        g = O._gps(meta)
        self.assertAlmostEqual(g["lat"], 55.75, places=3)
        self.assertAlmostEqual(g["lon"], 37.616667, places=3)
        r = O.file_meta({"file": base64.b64encode(tiff).decode(), "filename": "x.tif"})
        self.assertEqual(r["type"], "TIFF / RAW")
        self.assertIsNotNone(r["gps"])

    def test_office_meta(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Иван</dc:creator>"
                                            "<cp:lastModifiedBy>Пётр</cp:lastModifiedBy></cp:coreProperties>")
            z.writestr("word/document.xml", "<w:document/>")
        r = O.file_meta({"file": base64.b64encode(buf.getvalue()).decode(), "filename": "a.docx"})
        self.assertEqual(r["metadata"]["creator"], "Иван")
        self.assertIn("creator", r["sensitive_fields"])

    def test_job_cancel(self):
        j = T.Job()
        j.cancelled = True
        with self.assertRaises(T.Cancelled):
            T.pmap(lambda x: x, range(5), j)

    def test_sites_loaded(self):
        self.assertGreater(len(T.load_sites()), 400)

    def test_all_tools_registered(self):
        for name in ("harvester", "lookalikes", "crawl", "secrets", "file_meta", "reputation", "tracking",
                     "domain_history", "evidence_verify", "username", "dns"):
            self.assertIn(name, T.TOOLS)


class PlusTests(unittest.TestCase):
    def test_keccak512_vector(self):
        # оригинальный Keccak-512 отличается от SHA3-512 дополнением
        self.assertTrue(X.keccak512(b"").startswith("0eab42de4c3ceb9235fc91acffe746b2"))
        self.assertNotEqual(X.keccak512(b"abc"), __import__("hashlib").sha3_512(b"abc").hexdigest())

    def test_rfc3161_request_and_parse(self):
        import hashlib
        d = hashlib.sha256(b"manifest").digest()
        req = P.rfc3161_request(d, 12345)
        self.assertEqual(req[0], 0x30)
        self.assertIn(d, req)
        tst = P._der(0x30, P._der_int(1) + P._der(0x06, b"\x2a\x03") +
                     P._der(0x30, P._der(0x30, P.SHA256_OID + b"\x05\x00") + P._der(0x04, d)) +
                     P._der_int(777) + P._der(0x18, b"20261124101112Z"))
        token = P._der(0x30, P._der(0x06, b"\x2a\x03") + P._der(0xA0, P._der(0x04, tst)))
        info = P.rfc3161_parse_token(token)
        self.assertEqual(info["imprint"], d.hex())
        self.assertEqual(info["gen_time"], "2026-11-24 10:11:12 UTC")

    def test_intersections_dossier_attachments(self):
        s = new_store()
        a, b = s.add_case("A"), s.add_case("B")
        sa, _ = s.add_tool_result(a, "x", "q", {"m": "shared@corp.com", "ip": "93.184.216.34"})
        s.add_tool_result(b, "x", "q", {"m": "shared@corp.com"})
        inter = s.intersections(a)
        self.assertEqual([x["value"] for x in inter], ["shared@corp.com"])
        eid = next(e["id"] for e in s.entities(a) if e["value"] == "shared@corp.com")
        d = s.dossier(a, eid)
        self.assertEqual(d["other_cases"][0]["name"], "B")
        self.assertTrue(any(r["value"] == "93.184.216.34" for r in d["related"]))
        self.assertTrue(d["context"])
        s.add_attachment(sa, "screenshot", b"\x89PNG fake", "png")
        self.assertEqual(s.verify_snapshots(a)[1], [])
        data, _ = P.build_evidence_zip(s, s.case(a))
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        self.assertTrue(any(n.endswith(".png") for n in names))
        self.assertEqual(P.verify_evidence_zip(data)["verdict"], "целостность подтверждена")

    def test_graph_exports(self):
        import xml.dom.minidom
        s = new_store()
        cid = s.add_case("g")
        s.add_tool_result(cid, "x", "q", {"m": "a@b.com"})
        c = s.case(cid)
        xml.dom.minidom.parseString(X.graph_gexf(s, c))
        xml.dom.minidom.parseString(X.graph_graphml(s, c))
        self.assertIn("maltego.EmailAddress", X.graph_edges_csv(s, c).decode("utf-8-sig"))

    def test_import_sherlock_spiderfoot(self):
        r = X.import_file({"q": "https://github.com/jd\nhttps://www.reddit.com/user/jd\n"
                                "Total Websites Username Detected On : 2", "filename": "jd.txt"})
        self.assertEqual((r["format"], r["count"]), ("Sherlock TXT", 2))
        sf = "Scan Name,Updated,Type,Module,Source,F/P,Data\nx,1,EMAILADDR,sfp,s,0,admin@ex.com\n"
        r = X.import_file({"file": base64.b64encode(sf.encode()).decode(), "filename": "sf.csv"})
        self.assertEqual(r["format"], "SpiderFoot")
        self.assertIn(("email", "admin@ex.com"), P.extract_entities_data(r))

    def test_feed_parsing(self):
        ips, nets = X._parse_feed("ip", b"# c\n1.2.3.4\n5.6.7.8 ; note\n")
        self.assertEqual(len(ips), 2)
        ips, nets = X._parse_feed("cidr", b"10.0.0.0/8 ; SBL1\n")
        import ipaddress
        self.assertTrue(X._in_feed(int(ipaddress.ip_address("10.1.2.3")), (ips, nets)))
        ips, nets = X._parse_feed("json:prefixes.ip_prefix", b'{"prefixes":[{"ip_prefix":"3.0.0.0/15"}]}')
        self.assertEqual(len(nets), 1)

    def test_phishing_helpers(self):
        self.assertEqual(X._lev("paypa1", "paypal"), 1)
        self.assertEqual(X._reg_domain("login.secure.example.co.uk"), "example.co.uk")
        self.assertEqual(len(X.playbook_steps("email", "a@b.com")), 6)
        self.assertEqual(X.playbook_steps("email", "a@b.com")[3], ("whois", "b.com"))

    def test_new_tools_registered(self):
        for t in ("phishing", "ip_radar", "leaks", "capture", "import_file", "tsa"):
            self.assertIn(t, T.TOOLS)


class SQLInjectionTests(unittest.TestCase):
    PAYLOADS = ["x'); DROP TABLE cases;--", "' OR '1'='1", "1 UNION SELECT name, sql FROM sqlite_master--",
                "'; ATTACH DATABASE 'evil.db' AS e;--", "1; SELECT load_extension('x')", "\" OR \"\"=\"",
                "admin'/*", "1 AND (SELECT 1 FROM (SELECT SLEEP(5)))", "%' AND 1=1 AND '%'='"]

    def test_payloads_stored_as_plain_data(self):
        s = new_store()
        for p in self.PAYLOADS:
            cid = s.add_case(p)
            self.assertEqual(s.case(cid)["name"], p)          # сохранено буквально, не выполнено
            s.add_tool_result(cid, "ioc", p, {"text": p, "iocs": {"domain": ["evil.com"]}})
        self.assertTrue(set(self.PAYLOADS) <= {c["name"] for c in s.cases()})
        self.assertTrue(s.verify_audit()[0])                  # таблицы на месте, журнал цел

    def test_guard_rejects_unsafe_sql(self):
        s = new_store()
        bad = ["SELECT * FROM cases WHERE name='x'",            # строковый литерал
               "SELECT * FROM cases WHERE id=1; DROP TABLE cases",   # stacked query
               "SELECT * FROM cases -- comment", "SELECT /* c */ 1",
               "ATTACH DATABASE ? AS e", "PRAGMA writable_schema=1",
               'SELECT * FROM cases WHERE name="x"']
        for q in bad:
            with self.assertRaises(sqlite3.Error, msg=q):
                s.db.execute(q, ("x",) if "?" in q else ())
        with self.assertRaises(P.SQLInjectionError):      # число параметров не совпадает
            s.db.execute("SELECT * FROM cases WHERE id=?", ())
        with self.assertRaises(P.SQLInjectionError):      # подмена типа параметра
            s.db.execute("SELECT * FROM cases WHERE id=?", ([1],))
        with self.assertRaises(sqlite3.Error):            # авторизатор SQLite: DROP запрещён
            s.db.execute("DROP TABLE cases")
        with self.assertRaises(sqlite3.Error):
            s.db.execute("SELECT load_extension(?)", ("evil",))
        with self.assertRaises(sqlite3.Error):
            s.db.executescript("DELETE FROM cases")
        self.assertIsInstance(s.cases(), list)              # база цела

    def test_ui_ids_must_be_integers(self):
        import provenio_ui as U
        for bad in ("1 OR 1=1", "1;DROP TABLE cases", "' OR ''='"):
            with self.assertRaises(ValueError):
                U.api("state", {"case": [bad]}, {})


class AuthTests(unittest.TestCase):
    def acc(self):
        import provenio_auth as A
        return A, A.Accounts(os.path.join(tempfile.mkdtemp(prefix="pv_acc_"), "account.json"))

    def test_register_login_and_hash(self):
        A, acc = self.acc()
        self.assertFalse(acc.exists())
        acc.register("analyst_1", "Str0ng-pass!", "Str0ng-pass!", "1990-05-01", True, True)
        raw = open(acc.path, encoding="utf-8").read()
        self.assertNotIn("Str0ng-pass!", raw)          # пароль не хранится
        self.assertNotIn("1990", raw)                  # дата рождения не хранится
        self.assertIn("scrypt", raw)
        self.assertEqual(acc.login("ANALYST_1", "Str0ng-pass!")["username"], "analyst_1")
        with self.assertRaises(A.AuthError):
            acc.login("analyst_1", "wrong-password")
        with self.assertRaises(A.AuthError):         # второй аккаунт в той же папке не создаётся
            acc.register("other", "Str0ng-pass!", "Str0ng-pass!", "1990-05-01", True, True)

    def test_registration_rules(self):
        import datetime as dt
        A, acc = self.acc()
        young = (dt.date.today() - dt.timedelta(days=365 * 17)).isoformat()
        cases = [("ab", "Str0ng-pass!", "Str0ng-pass!", "1990-01-01", True, True),        # короткое имя
                 ("x' OR 1=1", "Str0ng-pass!", "Str0ng-pass!", "1990-01-01", True, True), # недопустимые символы
                 ("user1", "short", "short", "1990-01-01", True, True),                   # слабый пароль
                 ("user1", "password1", "password1", "1990-01-01", True, True),           # из словаря
                 ("user1", "Str0ng-pass!", "Other-pass!", "1990-01-01", True, True),      # не совпадают
                 ("user1", "Str0ng-pass!", "Str0ng-pass!", young, True, True),            # младше 18
                 ("user1", "Str0ng-pass!", "Str0ng-pass!", "", True, True),               # нет даты
                 ("user1", "Str0ng-pass!", "Str0ng-pass!", "1990-01-01", False, True),    # не принял условия
                 ("user1", "Str0ng-pass!", "Str0ng-pass!", "1990-01-01", True, "yes")]    # согласие только явное
        for c in cases:
            with self.assertRaises(A.AuthError, msg=str(c)):
                acc.register(*c)
        self.assertFalse(acc.exists())
        self.assertEqual(A.age_on("2000-06-15", dt.date(2018, 6, 14)), 17)
        self.assertEqual(A.age_on("2000-06-15", dt.date(2018, 6, 15)), 18)

    def test_lockout_and_password_change(self):
        A, acc = self.acc()
        acc.register("user1", "Str0ng-pass!", "Str0ng-pass!", "1990-01-01", True, True)
        for _ in range(5):
            with self.assertRaises(A.AuthError):
                acc.login("user1", "bad")
        with self.assertRaises(A.AuthError) as e:      # заблокировано даже с верным паролем
            acc.login("user1", "Str0ng-pass!")
        self.assertIn("Подождите", str(e.exception))
        acc.locked_until = 0
        acc.change_password("Str0ng-pass!", "N3w-secret-pw", "N3w-secret-pw")
        self.assertTrue(acc.login("user1", "N3w-secret-pw"))

    def test_wipe_data_dir(self):
        import provenio_auth as A
        d = tempfile.mkdtemp(prefix="pv_wipe_")
        os.makedirs(os.path.join(d, "snapshots"))
        for f in ("provenio.db", "settings.json", "account.json", "portable.txt", os.path.join("snapshots", "a.html")):
            open(os.path.join(d, f), "w").close()
        self.assertEqual(A.wipe_data_dir(d), [])
        self.assertEqual(os.listdir(d), ["portable.txt"])

    def test_redact_hides_keys(self):
        T.configure({"keys": {"shodan": "SECRETKEY123456"}})
        try:
            self.assertNotIn("SECRETKEY123456", T.redact("HTTPError https://api.shodan.io/x?key=SECRETKEY123456"))
        finally:
            T.configure({"keys": {}})


class LabTests(unittest.TestCase):
    """XSS-лаборатория: уязвимости на месте (иначе лабы нерешаемы), защита там, где задумана."""

    def get(self, path, data=None):
        import urllib.request
        import urllib.parse
        import provenio_labs as L
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        url = f"http://127.0.0.1:{L.ensure_server()}{path}"
        try:
            r = op.open(url, urllib.parse.urlencode(data).encode() if data else None)
            return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode()

    def test_catalog(self):
        import provenio_labs as L
        self.assertEqual(len(L.LABS), 14)
        self.assertEqual({l["level"] for l in L.LABS}, {1, 2, 3, 4, 5})
        for lab in L.catalog():
            self.assertNotIn("solution", lab)          # решение не уходит в интерфейс без запроса
            self.assertEqual(len(lab["hints"]), 3)

    def test_vulnerable_contexts(self):
        from urllib.parse import quote as q
        self.assertIn("<script>alert(1)</script>", self.get("/lab/1/?q=" + q("<script>alert(1)</script>"))[2])
        self.assertIn('value="" onmouseover="alert(1)"', self.get("/lab/3/?q=" + q('" onmouseover="alert(1)'))[2])
        self.assertIn("var query = '\\\\';alert(1)//'", self.get("/lab/5/?q=" + q("\\';alert(1)//"))[2])
        self.assertIn('href="javascript:alert(1)"', self.get("/lab/6/?site=" + q("javajavascript:script:alert(1)"))[2])
        self.assertIn("</script><script>alert(1)</script>", self.get("/lab/7/?user=" + q("</script><script>alert(1)</script>"))[2])
        self.assertIn("&#x27;);alert(1);//", self.get("/lab/8/?q=" + q("');alert(1);//"))[2])

    def test_defenses_that_must_hold(self):
        from urllib.parse import quote as q
        import provenio_labs as L
        code, _, body = self.get("/lab/9/?q=" + q("<img src=x onerror=alert(1)>"))
        self.assertEqual(code, 403)
        self.assertIn("<details open ontoggle=print()>", self.get("/lab/9/?q=" + q("<details open ontoggle=print()>"))[2])
        cleaned = L.sanitize10("<img src=x onerror=alert(1)><script>alert(1)</script><SCRIPT src=//x></SCRIPT>")
        self.assertNotIn("onerror", cleaned)
        self.assertNotIn("script", cleaned.lower())
        self.assertIn("<svg/onload=alert(1)>", L.sanitize10("<svg/onload=alert(1)>"))
        self.assertEqual(L.sanitize14('<a href="javascript:x" onclick="y" id="z">t</a><script>q</script>'), '<a id="z">t</a>q')
        _, hdr, body = self.get("/lab/13/?id=x")
        self.assertIn("script-src", hdr.get("Content-Security-Policy", ""))
        self.assertEqual(self.get("/lab/13/api/user?callback=print")[2], 'print({"name":"guest","id":1})')
        self.assertTrue(self.get("/lab/13/api/user?callback=" + q("alert(1);x"))[2].startswith("callback("))
        self.assertIn(L.SECRET, self.get("/lab/1/")[2])          # ключ решения — только на страницах-жертвах
        L.set_exploit(11, "<p>trap</p>")
        self.assertNotIn(L.SECRET, self.get("/exploit/11")[2])
        with self.assertRaises(ValueError):
            L.set_exploit(1, "x")

    def test_stored_and_reset(self):
        import provenio_labs as L
        self.get("/lab/2/", {"name": "<b>n</b>", "text": "<i>stored</i>"})
        body = self.get("/lab/2/")[2]
        self.assertIn("<i>stored</i>", body)
        self.assertIn("&lt;b&gt;n&lt;/b&gt;", body)
        L.reset(2)
        self.assertNotIn("<i>stored</i>", self.get("/lab/2/")[2])

    def test_lab_server_only_localhost(self):
        import http.client
        import provenio_labs as L
        c = http.client.HTTPConnection("127.0.0.1", L.ensure_server())
        c.request("GET", "/lab/1/", headers={"Host": "evil.example"})
        self.assertEqual(c.getresponse().status, 403)


class SecTests(unittest.TestCase):
    def test_magic_chains(self):
        import base64
        import gzip
        import provenio_sec as S
        secret = b"flag{provenio} the password is hunter2"
        cases = {
            base64.b64encode(gzip.compress(secret)).decode(): ["base64", "decompress"],
            base64.b64encode(bytes(c ^ 0x2a for c in secret)).decode(): ["base64", "xor 0x2a"],
            bytes(c ^ 7 for c in gzip.compress(secret)).hex(): ["hex", "xor 0x07", "decompress"],
            secret.hex(): ["hex"],
        }
        for q, chain in cases.items():
            r = S.magic_tool({"q": q})
            self.assertEqual(r["output"]["text"], secret.decode(), q[:20])
            self.assertEqual([s["op"] for s in r["steps"]], chain)
        self.assertEqual(S.magic_tool({"q": "Uryyb jbeyq, guvf vf n frperg zrffntr"})["output"]["text"],
                         "Hello world, this is a secret message")
        self.assertEqual(S.magic_tool({"q": "hello world plain text"})["steps"], [])
        r = S.magic_tool({"q": "recipe: b64 > gunzip\n" + base64.b64encode(gzip.compress(b"hi")).decode()})
        self.assertEqual(r["output"]["text"], "hi")
        with self.assertRaises(ValueError):
            S.magic_tool({"q": "recipe: nope\nabc"})

    def test_email_headers(self):
        import provenio_sec as S
        orig = S.X.geolocate_ips
        S.X.geolocate_ips = lambda ips: {}       # офлайн
        self.addCleanup(setattr, S.X, "geolocate_ips", orig)
        hdr = ("Received: from a.evil.ru (a.evil.ru [185.220.101.4]) by mx.bank.com with ESMTPS; Mon, 23 Nov 2026 10:00:05 +0000\n"
               "Received: from [192.168.1.2] (x [93.184.216.34]) by a.evil.ru with ESMTPSA; Mon, 23 Nov 2026 10:00:01 +0000\n"
               "Authentication-Results: mx.bank.com; spf=softfail; dkim=pass header.d=evil.ru; dmarc=fail\n"
               "DKIM-Signature: v=1; d=evil.ru; s=s1; b=x\n"
               "From: \"PayPal\" <service@paypal.com>\nReply-To: r@paypal-help.top\nReturn-Path: <b@evil.ru>\nSubject: hi\n")
        r = S.email_headers({"q": hdr})
        self.assertEqual(r["verdict"], "подозрительное")
        self.assertEqual(len(r["hops"]), 2)
        self.assertEqual(r["hops"][0]["by"], "a.evil.ru")            # от отправителя к получателю
        self.assertEqual(r["hops"][1]["delay"], 4.0)
        self.assertEqual(r["origin_ip"], "93.184.216.34")
        texts = " ".join(f["text"] for f in r["flags"])
        for needle in ("Reply-To", "DMARC = fail", "Return-Path", "DKIM"):
            self.assertIn(needle, texts)
        with self.assertRaises(ValueError):
            S.email_headers({"q": "просто текст без заголовков"})

    def test_ct_parsing_and_matching(self):
        import provenio_sec as S
        self.assertEqual(S.tile_path(1234067), "x001/x234/067")
        self.assertEqual(S.tile_path(5), "005")
        # минимальный SAN: OID subjectAltName → OCTET STRING → SEQUENCE{[2]"a.com",[2]"b.org"}
        gn = b"\x82\x05a.com\x82\x05b.org"
        san = b"\x06\x03\x55\x1d\x11\x04" + bytes([len(gn) + 2]) + b"\x30" + bytes([len(gn)]) + gn
        self.assertEqual(S.san_names(b"\x30\x00" + san), ["a.com", "b.org"])
        cert = b"\x30\x10" + san
        leaf = (1700000000000).to_bytes(8, "big") + b"\x00\x00" + len(cert).to_bytes(3, "big") + cert + b"\x00\x00" + b"\x00\x00"
        self.assertEqual(S.parse_data_tile(leaf + leaf), [(1700000000000, ["a.com", "b.org"])] * 2)
        self.assertEqual(S.ct_match("paypa1-login.com", ["paypal"], []), "paypal")
        self.assertEqual(S.ct_match("secure-sberbanc.ru", ["sberbank"], []), "sberbank")
        self.assertIsNone(S.ct_match("www.paypal.com", ["paypal"], ["paypal.com"]))
        self.assertIsNone(S.ct_match("example.org", ["paypal"], []))

    def test_jpeg_quality_estimate(self):
        import provenio_sec as S
        for q in (50, 75, 90):
            sc = 5000 / q if q < 50 else 200 - 2 * q
            nat = [min(255, max(1, int((v * sc + 50) // 100))) for v in S.STD_LUMA]
            zz = [0] * 64
            for i in range(64):
                zz[i] = nat[S.ZIGZAG[i]]
            self.assertEqual(S.jpeg_quality({0: zz}), (q, True))


class UniqueTests(unittest.TestCase):
    def test_ots_roundtrip_and_info(self):
        import hashlib
        import provenio_unique as U
        d = hashlib.sha256(b"x").digest()
        root = U.OTS(d)
        child = U.OTS(U._op(0xF0, b"\x01\x02", d))
        child.att.append((U.ATT_PENDING, U._uvar(len(b"https://cal.example")) + b"https://cal.example"))
        root.ops.append((0xF0, b"\x01\x02", child))
        btc = U.OTS(U._op(0x08, b"", d))
        btc.att.append((U.ATT_BTC, U._uvar(840000)))
        root.ops.append((0x08, b"", btc))
        data = U.ots_file(d, root)
        d2, r2 = U.ots_parse_file(data)
        self.assertEqual(d2, d)
        self.assertEqual(U.ots_file(d2, r2), data)
        info = U.ots_info(data)
        self.assertEqual(info["pending"], ["https://cal.example"])
        self.assertEqual(info["bitcoin"][0]["height"], 840000)
        self.assertEqual(info["bitcoin"][0]["merkle"], hashlib.sha256(d).digest()[::-1].hex())
        with self.assertRaises(ValueError):
            U.ots_parse_file(b"not an ots file")

    def test_verify_html_and_anchors(self):
        import provenio_unique as U
        s = new_store()
        cid = s.add_case("verify")
        s.add_tool_result(cid, "ioc", "1.2.3.4", {"text": "1.2.3.4"})
        aid = s.add_anchor(cid, "audit", "audit_head:x", "ab" * 32, b"proof")
        self.assertEqual(s.anchors(cid)[0]["id"], aid)
        self.assertEqual(len(s.anchors(pending_only=True)), 1)
        s.update_anchor(aid, b"proof2", "confirmed", 840000, "2026-01-01 00:00 UTC")
        self.assertEqual(s.anchors(cid)[0]["height"], 840000)
        page = U.build_verify_html(s, s.case(cid), [{"kind": "OTS", "digest": "ab", "status": "ok"}]).decode()
        self.assertIn("crypto.subtle", page)
        data = json.loads(page.split('type="application/json">', 1)[1].split("</script>", 1)[0])
        self.assertEqual(len(data["files"]), 1)
        self.assertTrue(data["files"][0]["b64"])
        self.assertEqual(data["audit"][-1]["hash"], s.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()[0])

    def test_ach_storage(self):
        s = new_store()
        cid = s.add_case("ach")
        self.assertEqual(s.ach_get(cid), (None, None))
        m = {"hyps": [{"id": 1, "text": "А"}], "ev": [{"id": 2, "text": "' OR 1=1 --"}], "cells": {"2": {"1": "I"}}}
        s.ach_set(cid, m)
        self.assertEqual(s.ach_get(cid)[0], m)
        s.ach_set(cid, {"hyps": [], "ev": [], "cells": {}})
        self.assertEqual(s.ach_get(cid)[0]["hyps"], [])

    def test_overpass_query(self):
        import provenio_unique as U
        q = U.overpass_query(("church", ""), [("river", "", 200), ("custom", "man_made=crane", 99999)], [55.7, 37.5, 55.8, 37.7], 'Никол\\"')
        self.assertIn('[bbox:55.70000,37.50000,55.80000,37.70000]', q)
        self.assertIn('["name"~"Никол",i]', q)                # кавычки и спецсимволы вырезаны
        self.assertIn('(around.a:200)', q)
        self.assertIn('nwr["man_made"="crane"](around.a:5000)', q)   # расстояние ограничено
        with self.assertRaises(ValueError):
            U.overpass_query(("custom", 'x"];out;'), [], [0, 0, 1, 1])

    def test_pattern_of_life_timezone(self):
        import datetime as dt
        import random
        import provenio_unique as U
        rnd = random.Random(1)
        base = dt.datetime(2026, 1, 5, tzinfo=dt.timezone.utc)
        ts = []
        for day in range(60):
            for _ in range(rnd.randint(4, 9)):
                local_h = rnd.choice(list(range(8, 24)))           # человек спит 00–08 по местному
                ts.append((base + dt.timedelta(days=day, hours=local_h - 3, minutes=rnd.randint(0, 59))).timestamp())
        r = U.pattern_of_life({"q": "\n".join(str(int(t)) for t in ts)})
        self.assertLessEqual(abs(r["utc_offset"] - 3), 1)       # UTC+3
        self.assertEqual(sum(map(sum, r["heat_utc"])), r["events"])
        with self.assertRaises(ValueError):
            U.pattern_of_life({"q": "2026-01-01"})

    def test_attribution_helpers(self):
        import provenio_unique as U
        a, _ = U._simhash("<html><body>" + "<div><p><a></a></p></div>" * 30 + "</body></html>")
        b, _ = U._simhash("<html><body>" + "<div><p><a></a></p></div>" * 31 + "</body></html>")
        c, _ = U._simhash("<html>" + "<table><tr><td><span></span></td></tr></table>" * 30 + "</html>")
        self.assertGreater(U._sim(a, b), U._sim(a, c))
        self.assertEqual(U._dom("https://www.Example.com/path"), "example.com")
        with self.assertRaises(ValueError):
            U.attribution("one.com")


class CollabTests(unittest.TestCase):
    """3.7: совместная работа над кейсом на расстоянии (вместо доступа с телефона)."""

    def test_network_rules(self):
        import provenio_collab as CO
        self.assertTrue(CO.client_allowed("192.168.1.5"))
        self.assertTrue(CO.client_allowed("10.0.0.7"))
        self.assertTrue(CO.client_allowed("100.101.102.103"))          # Tailscale
        self.assertFalse(CO.client_allowed("8.8.8.8"))
        self.assertFalse(CO.client_allowed("127.0.0.1"))               # с этого компьютера — только через туннель
        self.assertTrue(CO.client_allowed("127.0.0.1", tunnel_on=True))

    def _store_two_cases(self):
        s = new_store()
        a, b = s.add_case("Наш"), s.add_case("Чужой")
        ids = {}
        for c in (a, b):
            dg, fn = s._save_snapshot(f"<p>x{c}@example.org</p>".encode(), "html")
            sid = s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (c, "https://a.example/", "https://a.example/", "2026-01-11 10:00:00 UTC",
                                                                "OK 200", "A", dg, 24, fn, "web", "text/html")).lastrowid
            s._link_entities(c, sid, {("email", f"x{c}@example.org")})
            s.db.commit()
            ids[c] = {"src": sid, "file": fn, "step": s.chain_add(c, "note", "шаг"),
                      "ent": s.entities(c)[0]["id"]}
        return s, a, b, ids

    def test_guest_sees_only_invited_case(self):
        import provenio_collab as CO
        s, a, b, ids = self._store_two_cases()
        ed = {"case": a, "role": "editor", "token": "t1"}
        ok = lambda p, q=None, body=None: CO.check(s, p, q or {}, body or {}, ed)   # noqa: E731
        self.assertEqual(ok("state", {"case": [str(a)]}), a)
        self.assertEqual(ok("note", body={"id": ids[a]["src"], "note": "x"}), a)
        self.assertEqual(ok("chain", body={"action": "delete", "id": ids[a]["step"]}), a)
        self.assertEqual(ok("dossier", {"case": [str(a)], "id": [str(ids[a]["ent"])]}), a)
        for path, q, body in (("state", {"case": [str(b)]}, {}),
                              ("note", {}, {"id": ids[b]["src"], "note": "x"}),                 # источник чужого кейса
                              ("chain", {}, {"action": "update", "id": ids[b]["step"], "title": "x"}),
                              ("merge", {}, {"case": a, "keep": ids[a]["ent"], "other": ids[b]["ent"]}),
                              ("settings", {}, {}), ("collab_admin", {}, {}), ("case", {}, {"name": "x"}),
                              ("intersections", {}, {}), ("notifications", {}, {}), ("auth/password", {}, {}),
                              ("labs", {}, {}), ("job", {}, {"name": "dns", "q": "x", "case": b})):
            with self.assertRaises(CO.Denied, msg=path):
                ok(path, q, body)
        self.assertEqual(CO.case_of_file(s, ids[b]["file"]), b)
        rv = {"case": a, "role": "reviewer", "token": "t2"}
        self.assertEqual(CO.check(s, "state", {"case": [str(a)]}, {}, rv), a)
        self.assertEqual(CO.check(s, "discuss", {}, {"case": a, "action": "comment", "text": "?"}, rv), a)
        for path, body in (("add", {"case": a, "url": "https://x"}), ("note", {"id": ids[a]["src"], "note": "x"}),
                           ("job", {"name": "dns", "q": "x"})):
            with self.assertRaises(CO.Denied, msg=path):
                CO.check(s, path, {}, body, rv)
        jobs = {"j1": {"owner": "host"}}
        with self.assertRaises(CO.Denied):
            CO.check(s, "job_status", {"id": ["j1"]}, {}, ed, jobs)

    def test_invites_presence_and_discussion(self):
        import provenio_collab as CO
        s, a, _, _ = self._store_two_cases()
        inv = CO.invite_create(a, "editor", "Анна", 1)
        self.assertEqual(CO.invite_by_token(inv["token"])["id"], inv["id"])
        CO.invite_revoke(inv["id"])
        self.assertIsNone(CO.invite_by_token(inv["token"]))
        with self.assertRaises(ValueError):
            CO.invite_create(a, "admin")
        CO.PRES.clear()
        CO.beat("host", "Хозяин", "owner", False, a, "graph", {"id": "s1"})
        r = CO.beat("g1", "Анна", "editor", True, a, "src")
        self.assertEqual({p["name"] for p in r["peers"]}, {"Хозяин", "Анна"})
        CO.record("host", "Хозяин", a, "add")
        ev = CO.beat("g1", "Анна", "editor", True, a, "src", since=r["seq"])["events"]
        self.assertEqual([e["text"] for e in ev], ["архивировал(а) страницу"])
        self.assertEqual(CO.beat("host", "Хозяин", "owner", False, a, since=r["seq"])["events"], [])   # свои — не показываем
        d = CO.discuss(s, a, {"action": "comment", "text": "Проверь домен", "target": {"kind": "source", "id": "s1"}}, "Анна", True)
        cid = d["comments"][0]["id"]
        CO.discuss(s, a, {"action": "reply", "id": cid, "text": "Ок"}, "Хозяин")
        with self.assertRaises(ValueError):
            CO.discuss(s, a, {"action": "delete", "id": cid}, "Борис", True)    # чужой комментарий гость не удалит
        d = CO.discuss(s, a, {"action": "task", "title": "WHOIS", "assignee": "Анна", "due": "2000-01-01"}, "Хозяин")
        self.assertTrue(d["tasks"][0]["overdue"])
        CO.discuss(s, a, {"action": "task_set", "id": d["tasks"][0]["id"], "status": "done"}, "Анна", True)
        self.assertEqual(CO.discuss_counts(s, a), {"open_comments": 1, "open_tasks": 0})

    def test_guest_server_end_to_end(self):
        import http.client
        import provenio_collab as CO
        import provenio_ui as U
        addrs = CO.local_addresses()
        if not addrs:
            self.skipTest("нет сетевого адреса")
        ip = addrs[0]["ip"]
        cid = U.S.add_case("Совместный")
        other = U.S.add_case("Закрытый")
        inv = CO.invite_create(cid, "editor", "тест", 1)
        U.collab_admin({"action": "start"})
        try:
            port = U.COLLAB["port"]

            def req(path, h=f"{ip}:{port}", method="GET", body=None, tok=None):
                c = http.client.HTTPConnection(ip, port, timeout=10)
                hd = {"Host": h, "Content-Type": "application/json"}
                if tok:
                    hd["X-Token"] = tok
                c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=hd)
                r = c.getresponse()
                return r.status, r.read().decode("utf-8", "replace")
            self.assertEqual(req("/?inv=" + inv["token"], h="evil.example")[0], 403)   # DNS rebinding
            self.assertEqual(req("/")[0], 403)
            code, page = req("/?inv=" + inv["token"])
            self.assertEqual(code, 200)
            self.assertIn('PLAT="guest"', page)
            self.assertNotIn(U.TOKEN, page)                                         # токен хозяина гостю не отдаём
            self.assertEqual(req("/api/auth/login", method="POST", body={"username": "x", "password": "y"}, tok=inv["token"])[0], 400)
            code, body = req("/api/auth/join", method="POST", body={"inv": inv["token"], "name": "Анна"}, tok=inv["token"])
            self.assertEqual(code, 200)
            g = json.loads(body)["token"]
            code, body = req("/api/cases", tok=g)
            self.assertEqual([c["id"] for c in json.loads(body)], [cid])
            self.assertEqual(req(f"/api/state?case={other}", tok=g)[0], 403)
            self.assertEqual(req(f"/api/state?case={cid}", tok=g)[0], 200)
            self.assertEqual(req("/api/settings", tok=g)[0], 403)
            self.assertEqual(req(f"/download/json?case={other}&t={g}")[0], 403)
            self.assertEqual(req("/api/chain", method="POST", body={"action": "add", "case": cid, "kind": "note", "title": "от гостя"}, tok=g)[0], 200)
            self.assertTrue(any(e["name"] == "Анна" and e["case"] == cid for e in CO.EVENTS))
            self.assertIn(req("/api/cases", tok=U.TOKEN)[0], (401, 403))                 # токен страницы хозяина тут не работает
            U.collab_admin({"action": "revoke", "id": inv["id"]})
            self.assertIn(req("/api/cases", tok=g)[0], (401, 403))
        finally:
            U.collab_admin({"action": "stop"})
        self.assertFalse(U.collab_admin({})["on"])


class SearchTrashReportTests(unittest.TestCase):
    """3.7 (J): поиск по всем кейсам, корзина, отчёт на языке интерфейса."""

    def _src(self, s, c, text, title="Страница"):
        dg, fn = s._save_snapshot(f"<p>{text}</p>".encode(), "html")
        sid = s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (c, "https://a.example/", "https://a.example/", "2026-01-11 10:00:00 UTC",
                                                            "OK 200", title, dg, 24, fn, "web", "text/html")).lastrowid
        s.db.commit()
        return sid

    def test_search_across_cases(self):
        s = new_store()
        a, b = s.add_case("Первый"), s.add_case("Второй")
        self._src(s, a, "Встреча назначена в Казани у фонтана")
        sid = self._src(s, b, "Казань упоминается и здесь")
        s._link_entities(b, sid, {("email", "kazan@example.org")})
        s.chain_add(a, "note", "Проверить казанский адрес")
        s.db.commit()
        r = s.search("казан")
        self.assertEqual({x["case_name"] for x in r}, {"Первый", "Второй"})
        self.assertTrue(any("\x02" in x["snippet"] for x in r if x["kind"] == "source"))
        self.assertTrue(any(x["kind"] == "step" for x in r))
        self.assertEqual(s.search("x"), [])                                 # слишком короткий запрос
        s.delete_source(sid)
        self.assertFalse(any(x["kind"] == "source" and x["case"] == b for x in s.search("казан")))

    def test_trash_restores_source_even_if_id_reused(self):
        s = new_store()
        c = s.add_case("Корзина")
        sid = self._src(s, c, "x")
        s._link_entities(c, sid, {("email", "a@example.org")})
        s.add_attachment(sid, "screenshot", b"\x89PNG\r\n\x1a\nxx", "png")
        s.db.commit()
        s.delete_source(sid)
        self.assertEqual((s.sources(c), s.entities(c)), ([], []))
        newer = self._src(s, c, "y", "Новая")                               # номер мог достаться новому источнику
        tid = s.trash(c)[0]["id"]
        s.restore(tid)
        titles = sorted(x["title"] for x in s.sources(c))
        self.assertEqual(titles, ["Новая", "Страница"])
        back = next(x for x in s.sources(c) if x["title"] == "Страница")
        self.assertIn(back["id"], s.entities(c)[0]["src"] if "src" in s.entities(c)[0] else [l[1] for l in s.db.execute("SELECT entity_id, source_id FROM links")])
        self.assertEqual(len(s.attachments(c).get(back["id"], [])), 1)
        self.assertEqual(s.trash(c), [])
        self.assertTrue(any(x["id"] == newer for x in s.sources(c)))
        st = s.chain_add(c, "note", "шаг")
        ch = s.chain_add(c, "note", "продолжение", parent_id=st)
        s.chain_delete(st)
        s.restore(s.trash(c)[0]["id"])
        self.assertEqual(next(x for x in s.chain(c) if x["id"] == ch)["parent_id"], st)
        s.chain_delete(st)
        s.trash_purge(c)
        self.assertEqual(s.trash(c), [])

    def test_report_translation_keeps_case_data(self):
        import provenio_ui as U
        D = {"Отчёт": "Report", "Источники": "Sources", "из": "of"}
        html_in = ('<style>h1:before{content:"Отчёт"}</style><h1>Отчёт</h1><p>Источники</p><p>3 из 5</p>'
                   '<p>Операция «Фантом»</p><script>var x="Отчёт"</script>')
        out = U.tr_markup(D, html_in)
        self.assertIn("<h1>Report</h1>", out)
        self.assertIn("<p>Sources</p>", out)
        self.assertIn("<p>3 of 5</p>", out)
        self.assertIn("<p>Операция «Фантом»</p>", out)                  # данные кейса не переводятся
        self.assertIn('content:"Отчёт"', out)
        self.assertIn('var x="Отчёт"', out)
        self.assertIsNone(U.lang_dict("ru"))
        en = U.lang_dict("en")
        self.assertEqual(en["Источники"], "Sources")
        if "es" in U.available_langs():
            self.assertIn("Источники", U.lang_dict("es"))

    def test_guest_cannot_search_or_purge(self):
        import provenio_collab as CO
        s = new_store()
        c = s.add_case("Г")
        sess = {"case": c, "role": "editor", "token": "t"}
        for path, body in (("search", {}), ("trash", {"action": "purge", "case": c}), ("backup", {})):
            with self.assertRaises(CO.Denied):
                CO.check(s, path, {}, body, sess)
        self.assertEqual(CO.check(s, "trash", {"case": [str(c)]}, {}, sess), c)


class VaultBackupUpdateTests(unittest.TestCase):
    """3.7 (K): шифрование базы паролем, резервные копии, обновление внутри программы."""

    def setUp(self):
        import provenio_vault as VT
        self.VT = VT
        self.d = tempfile.mkdtemp(prefix="pv_vault_")
        self._old = (P.DATA_DIR, P.DB_PATH)
        P.DATA_DIR, P.DB_PATH = self.d, os.path.join(self.d, "provenio.db")
        VT.forget()

    def tearDown(self):
        P.DATA_DIR, P.DB_PATH = self._old
        self.VT.forget()

    def test_aes_gcm_nist_vector(self):
        if not self.VT.available():
            self.skipTest("только Windows")
        ct, tag = self.VT._gcm(bytes(32), bytes(16), bytes(12), aad=b"")
        self.assertEqual((ct.hex(), tag.hex()), ("cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"))

    def test_encrypt_cycle_and_password_change(self):
        VT = self.VT
        if not VT.available():
            self.skipTest("только Windows")
        s = P.Store(P.DB_PATH, os.path.join(self.d, "snaps"))
        s.add_case("Секретный кейс")
        VT.enable("Pass-one-111")
        self.assertTrue(VT.enabled())
        s.db.close()
        self.assertTrue(VT.encrypt_db())
        self.assertFalse(os.path.exists(P.DB_PATH))
        with open(VT.enc_path(), "rb") as f:
            self.assertNotIn("Секретный".encode(), f.read())
        self.assertTrue(VT.locked_at_start())
        VT.forget()
        with self.assertRaises(ValueError):
            VT.unlock("wrong")
        VT.rewrap("Pass-one-111", "Pass-two-222")
        VT.forget()
        with self.assertRaises(ValueError):
            VT.unlock("Pass-one-111")
        VT.unlock("Pass-two-222")
        VT.decrypt_db()
        s2 = P.Store(P.DB_PATH, os.path.join(self.d, "snaps"))
        self.assertEqual([c["name"] for c in s2.cases()], ["Секретный кейс"])
        s2.db.close()
        VT.disable("Pass-two-222")
        self.assertFalse(VT.enabled())
        self.assertTrue(os.path.exists(P.DB_PATH))

    def test_backup_and_restore_bytes(self):
        VT = self.VT
        s = P.Store(P.DB_PATH, os.path.join(self.d, "snaps"))
        s.add_case("До копии")
        s._save_snapshot(b"<p>snap</p>", "html")
        r = VT.backup_now(s)
        self.assertFalse(r["encrypted"])
        self.assertEqual(r["snapshots_copied"], 1)
        names = [b["name"] for b in VT.backups()]
        self.assertEqual(names, [r["name"]])
        db = VT.restore_db_bytes(r["name"])
        self.assertTrue(db.startswith(b"SQLite format 3"))
        with self.assertRaises(ValueError):
            VT.read_backup("../provenio.db")
        os.remove(os.path.join(s.snap_dir, os.listdir(s.snap_dir)[0]))
        self.assertEqual(VT.restore_snapshots(s.snap_dir), 1)
        s.db.close()
        if VT.available():
            VT.enable("Pass-one-111")
            s3 = P.Store(P.DB_PATH, os.path.join(self.d, "snaps"))
            time.sleep(1.1)                                   # имя копии — с точностью до секунды
            r2 = VT.backup_now(s3)
            self.assertTrue(r2["encrypted"] and r2["name"].endswith(".pvbak"))
            self.assertTrue(VT.restore_db_bytes(r2["name"]).startswith(b"SQLite format 3"))
            VT.forget()
            with self.assertRaises(ValueError):
                VT.read_backup(r2["name"])
            s3.db.close()

    def test_update_sums_and_assets(self):
        VT = self.VT
        sums = VT.parse_sums("ab" * 32 + "  Provenio-Setup-3.7.0.exe\n" + "cd" * 32 + " *Provenio-3.7.0-portable.exe\n")
        self.assertEqual(sums["Provenio-Setup-3.7.0.exe"], "ab" * 32)
        self.assertEqual(sums["Provenio-3.7.0-portable.exe"], "cd" * 32)
        assets = [{"name": "Provenio-Setup-3.7.0.exe"}, {"name": "Provenio-3.7.0-portable.exe"}, {"name": "SHA256SUMS.txt"}]
        self.assertEqual(VT.pick_asset(assets, False)["name"], "Provenio-Setup-3.7.0.exe")
        self.assertEqual(VT.pick_asset(assets, True)["name"], "Provenio-3.7.0-portable.exe")


class OnboardingAccessibilityTests(unittest.TestCase):
    """3.7 (L): тур и учебный кейс, доступность, большие кейсы."""

    def test_demo_case_is_offline_and_teaches(self):
        import provenio_ui as U
        r = U.demo_case()
        c = r["id"]
        self.assertTrue(r["name"].startswith("Учебный кейс"))
        srcs = U.S.sources(c)
        self.assertEqual(len(srcs), 4)
        self.assertTrue(all(".example" in s["url"] or s["kind"] == "tool" for s in srcs))   # только зарезервированная зона
        vals = {e["value"] for e in U.S.entities(c)}
        self.assertIn("info@primer-group.example", vals)
        self.assertTrue(any(x["kind"] == "conclusion" for x in U.S.chain(c)))
        self.assertTrue(P.contradictions(U.S, c))                         # есть что найти
        r2 = U.demo_case()["name"]                                         # второй — под другим именем
        self.assertTrue(r2.startswith("Учебный кейс") and r2 != r["name"])

    def test_accessibility_prefs(self):
        import provenio_ui as U
        out = U.save_prefs({"zoom": "1.3", "contrast": "high", "cvd": True, "tour_done": True})
        self.assertEqual((out["zoom"], out["contrast"], out["cvd"]), ("1.3", "high", True))
        with self.assertRaises(ValueError):
            U.save_prefs({"zoom": "3"})
        st = P.load_settings()
        self.assertTrue(st["tour_done"])
        U.save_prefs({"zoom": "1", "contrast": "normal", "cvd": False})
        css = U.PAGE.split("<style>")[1].split("</style>")[0]
        self.assertNotRegex(css.replace("--vh:calc(1vh", ""), r"(?<![\w.-])\d+vh\b")   # все vh — с учётом масштаба
        for s in ('data-contrast="__CONTRAST__"', ':root[data-contrast=high]', "prefers-reduced-motion", "TYCVD", "function startTour(",
                  "data-smore", "data-emore", "function applyZoom("):
            self.assertIn(s, U.PAGE)

    def test_guest_cannot_create_demo(self):
        import provenio_collab as CO
        s = new_store()
        with self.assertRaises(CO.Denied):
            CO.check(s, "demo_case", {}, {}, {"case": 1, "role": "editor", "token": "t"})


class LaunchConsoleTests(unittest.TestCase):
    """3.8: запуск с проверкой происхождения, консольный стиль, пульт."""

    def test_boot_info_is_real(self):
        import provenio_ui as U
        r = U.demo_case()
        b = U.boot_info()
        self.assertTrue(b["audit_ok"])
        self.assertGreater(b["audit_count"], 0)
        self.assertEqual(b["snap_ok"], b["snap_checked"])
        self.assertGreaterEqual(b["sources"], 4)
        self.assertEqual(b["tools"], len(T.TOOLS))
        self.assertIn("ru", b["langs"])
        src = U.S.sources(r["id"])[0]                      # подменённый снимок должен быть замечен
        path = os.path.join(U.S.snap_dir, src["snapshot"])
        orig = open(path, "rb").read()
        try:
            open(path, "wb").write(orig + b"x")
            self.assertEqual(U.boot_info()["snap_checked"] - U.boot_info()["snap_ok"], 1)
        finally:
            open(path, "wb").write(orig)

    def test_guest_has_no_boot_and_page_has_console(self):
        import provenio_collab as CO
        import provenio_ui as U
        with self.assertRaises(CO.Denied):
            CO.check(new_store(), "boot", {}, {}, {"case": 1, "role": "editor", "token": "t"})
        for s in ("function bootSeq(", 'id="p-pult"', "html.console .stats", "function pultOpen(", '"pult","src"', 'chk("sboot"'):
            self.assertIn(s, U.PAGE)
        self.assertTrue(P.OPTIONS["boot_anim"])


class ProofBatchTests(unittest.TestCase):
    """3.9 (партия 1): протокол осмотра, окно времени, штамп, цитаты, приложения, отсутствие."""

    def _src(self, s, c, body):
        dg, fn = s._save_snapshot(body.encode(), "html")
        sid = s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (c, "https://a.example/", "https://a.example/", "2026-01-11 10:00:00 UTC",
                                                            "OK 200", "A", dg, len(body), fn, "web", "text/html")).lastrowid
        s.db.commit()
        return sid

    def test_appendix_chain_detects_gap(self):
        import provenio_proof as PF
        a = PF.appendix_chain([("x", "11"), ("y", "22"), ("z", "33")], 5)
        self.assertEqual([n for n, *_ in a], [1, 2, 3])
        self.assertEqual(a[1][3], PF.chain_link(a[0][3], "22"))
        b = PF.appendix_chain([("x", "11"), ("z", "33")], 5)               # пропущено приложение — звено другое
        self.assertNotEqual(a[2][3], b[1][3])
        self.assertTrue(a[0][4].startswith("PV|5|1|"))
        import provenio_qr as Q
        self.assertEqual(len(Q.qr_matrix(a[0][4])), 25)

    def test_quote_must_be_in_snapshot(self):
        import provenio_proof as PF
        s = new_store()
        c = s.add_case("Цитаты")
        sid = self._src(s, c, "<html><title>T</title><h1>Компания «Маяк»</h1><p>Офис   переехал в   Котку весной.</p><script>var x='скрыто'</script>")
        q = PF.add_quote(s, c, sid, "офис переехал в Котку")
        self.assertEqual(q["quote"], "Офис переехал в Котку")
        self.assertIn("#:~:text=", q["fragment"])
        self.assertTrue(any(x["id"] == q["step"] for x in s.chain(c)))
        self.assertIn("Компания «Маяк»", PF.page_text(s.snapshot_bytes(s.source(sid))))
        for bad in ("скрыто", "офис в Котку"):
            with self.assertRaises(ValueError):
                PF.find_quote(s, sid, bad)
        self.assertIn("<mark>", PF.quotes_html(s, c))
        self.assertIn("Приложение № 1", PF.report_appendix(s, s.case(c)))

    def test_protocol_html_and_absence(self):
        import gzip
        import provenio_proof as PF
        p = {"no": 7, "case": "К", "url": "https://a.example/", "host": "a.example", "place": {"Компьютер": "pc"},
             "ntp": {"Часы в порядке": True}, "dns": {"IPv4": ["192.0.2.1"], "IPv6": []}, "route": {"Маршрут": []},
             "tls": {"Узел": "a.example"}, "headers": {"Код": 200, "Заголовки": {"Server": "x"}},
             "window": {"bitcoin": {"Блок": 1, "Хэш": "ab", "Время блока (UTC)": "t"}, "nist": {}},
             "appendix": PF.appendix_chain([("снимок", "aa")], 1), "ots": "запрошено"}
        h = PF.protocol_html(p)
        for x in ("ПРОТОКОЛ ОСМОТРА ИНТЕРНЕТ-СТРАНИЦЫ № 7", "Окно времени", "<td>да</td>", "Приложение № 1", "<svg"):
            self.assertIn(x, h)
        page = b"<html><h1>Example Domain</h1><p>text</p></html>"
        old_get, old_json = T._get, T._get_json
        T._get = lambda url, **k: (200, {}, url, gzip.compress(page) if "archive.org/web" in url else page)
        T._get_json = lambda url, **k: [["urlkey", "timestamp"], ["a", "20260101120000"]]
        try:
            r = PF.absence({"q": "https://a.example/ | Example Domain; нет такого"})
        finally:
            T._get, T._get_json = old_get, old_json
        self.assertEqual([(x["На странице сейчас"], x["В архиве"]) for x in r["Фразы"]], [("есть", "есть"), ("нет", "нет")])
        self.assertEqual(r["Дата копии"], "2026-01-01 12:00")

    def test_guest_rules_for_proof(self):
        import provenio_collab as CO
        s = new_store()
        a, b = s.add_case("A"), s.add_case("B")
        sb = self._src(s, b, "<p>x</p>")
        ed = {"case": a, "role": "editor", "token": "t"}
        for path, body in (("stamp", {"id": sb, "data": "x"}), ("tls_witness", {"id": sb}), ("quote", {"case": a, "id": sb, "text": "x"})):
            with self.assertRaises(CO.Denied, msg=path):
                CO.check(s, path, {}, body, ed)
        self.assertIsNone(CO.check(s, "qr", {"text": ["x"]}, {}, ed))


class HiddenWebTests(unittest.TestCase):
    """3.9 (партия 2): мультиракурс, стёртое, скрытые данные, было ли на сайте, первоисточник."""

    def _net(self, pages, cdx):
        old = (T._get, T._get_json)

        def get(url, **k):
            for key, body in pages.items():
                if key in url:
                    return 200, {}, url, body.encode()
            raise OSError("нет страницы " + url)
        T._get = get
        T._get_json = lambda url, **k: cdx(url)
        self.addCleanup(lambda: (setattr(T, "_get", old[0]), setattr(T, "_get_json", old[1])))

    def test_hidden_data(self):
        import provenio_web2 as W
        page = ('<html><!-- TODO: staging api key in admin panel --><meta name="generator" content="WordPress 6.1">'
                '<input type="hidden" name="csrf" value="abc123"><div style="display:none">Старый телефон отдела</div>'
                '<script id="__NEXT_DATA__" type="application/json">{"props":{"email":"ceo@corp.example","userId":"998877","api":"https://int.corp.example/x"}}</script>'
                '<img alt="Офис на Ленина 5"></html>')
        self._net({"corp.example": page}, lambda u: [])
        r = W.hidden_data({"q": "https://corp.example"})
        self.assertEqual(len(r["Подозрительные комментарии"]), 1)
        self.assertEqual(r["Скрытые поля форм"][0]["Имя"], "csrf")
        self.assertIn("Старый телефон отдела", r["Скрытые блоки текста"][0])
        self.assertIn("ceo@corp.example", r["Найдено в данных"]["email"])
        self.assertIn("int.corp.example", r["Найдено в данных"]["домен"])
        self.assertEqual(r["Метатеги"]["generator"], "WordPress 6.1")

    def test_erased_and_was_on_site(self):
        import provenio_web2 as W
        v1 = "<p>Звоните: +7 900 111-22-33. Директор Иван Петров руководит компанией.</p>"
        v2 = "<p>Директор Иван Петров руководит компанией.</p>"
        self._net({"20200101": v1, "20220101": v2, "https://a.example/": v2},
                  lambda u: [["timestamp", "digest"], ["20200101000000", "a"], ["20220101000000", "b"]])
        r = W.erased({"q": "https://a.example/"})
        self.assertTrue(any("+7 900 111-22-33" in x for x in r["Исчезнувшие контакты"]))
        self.assertEqual(r["Правки (старые сверху)"][0]["Между"], "2020-01-01 → 2022-01-01")
        r2 = W.was_on_site({"q": "https://a.example/ | 2020-01-05 | Звоните: +7 900 111-22-33"})
        self.assertTrue(r2["Вывод"].startswith("Подтверждается"))
        r3 = W.was_on_site({"q": "https://a.example/ | 2020-01-05 | Совсем другой текст про склад в порту"})
        self.assertTrue(r3["Вывод"].startswith("Не подтверждается"))

    def test_multiview_detects_cloaking(self):
        import provenio_web2 as W
        old = W._open
        W._open = lambda url, ua, proxy=None, lang="", timeout=25: (200, url, (b"<title>Bank login</title><p>Enter your card number and password now.</p>"
                                                                                if "iPhone" in ua else b"<title>Blog</title><p>Nice recipes for cakes and pies.</p>"))
        try:
            r = W.multiview({"q": "https://a.example/"})
        finally:
            W._open = old
        self.assertIn("разное", r["Вывод"])
        self.assertEqual(r["Различия"][0]["Ракурс"], "Телефон")

    def test_first_source_orders_by_date(self):
        import provenio_web2 as W
        text = "<p>" + "Длинная уникальная фраза о сделке компании Маяк с портом Котка в две тысячи двадцатом году. " * 3 + "</p>"
        self._net({"orig.example": '<meta property="article:published_time" content="2020-03-01">' + text,
                   "copy.example": '<meta property="article:published_time" content="2021-05-01">' + text},
                  lambda u: {"articles": []} if "gdelt" in u else [])
        r = W.first_source({"q": "https://copy.example/a | https://orig.example/b"})
        self.assertEqual(r["Вероятный первоисточник"], "https://orig.example/b")


class UITests(unittest.TestCase):
    def test_page_and_api(self):
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer
        import provenio_ui as U
        srv = ThreadingHTTPServer(("127.0.0.1", 0), U.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # мимо системного прокси
        try:
            page = direct.open(base + "/").read().decode()
            self.assertIn(U.TOKEN, page)
            with self.assertRaises(urllib.error.HTTPError):
                direct.open(base + "/api/cases")             # без токена — 403

            tok = {"t": U.TOKEN}

            def call(path, body=None):
                req = urllib.request.Request(base + "/api/" + path, headers={"X-Token": tok["t"],
                                             "Content-Type": "application/json"},
                                             data=json.dumps(body).encode() if body is not None else None)
                return json.loads(direct.open(req).read())
            # до входа токен страницы открывает только вход, регистрацию и документы
            with self.assertRaises(urllib.error.HTTPError) as e:
                call("cases")
            self.assertEqual(e.exception.code, 401)
            self.assertIn("Условия", call("legal?doc=terms")["text"])
            self.assertFalse(call("auth/status")["exists"])
            reg = call("auth/register", {"username": "tester", "password": "Str0ng-pass!", "password2": "Str0ng-pass!",
                                         "birth": "1990-01-01", "accept_terms": True, "accept_privacy": True})
            tok["t"] = reg["token"]
            self.assertNotEqual(reg["token"], U.TOKEN)
            cid = call("case", {"name": "ui-test"})["id"]
            jid = call("job", {"name": "ioc", "q": "1.2.3.4 evil[.]com"})["id"]
            import time
            for _ in range(50):
                st = call("job_status?id=" + jid)
                if st["state"] != "running":
                    break
                time.sleep(0.1)
            self.assertEqual(st["state"], "done")
            saved = call("job_save", {"id": jid, "case": cid})
            self.assertGreaterEqual(saved["entities"], 2)
            state = call("state?case=" + str(cid))
            self.assertEqual(state["sources"][0]["kind"], "tool")
            self.assertIn("att", state["sources"][0])
            self.assertEqual(len(call("playbooks")), len(X.PLAYBOOKS))
            self.assertIsInstance(call("intersections"), list)
            labs = call("labs")
            self.assertEqual(len(labs["labs"]), 14)
            with self.assertRaises(urllib.error.HTTPError):    # без ключа со страницы-жертвы не засчитывается
                call("labs_solved", {"id": 1, "k": "fake"})
            self.assertTrue(call("labs_solved", {"id": 1, "k": labs["secret"], "fn": "alert"})["first"])
            self.assertIn("1", call("labs")["progress"]["solved"])
            self.assertIn("solution", call("labs_reveal", {"id": 3}))
            ct = call("ct", {"action": "config", "keywords": ["MyBrand", "x"], "allow": ["mybrand.com"]})
            self.assertEqual(ct["cfg"]["keywords"], ["mybrand"])           # слишком короткие отброшены
            self.assertFalse(ct["running"])
            self.assertEqual(call("anchors?case=" + str(cid)), [])
            self.assertIsNone(call("ach?case=" + str(cid))["data"])
            saved = call("ach", {"case": cid, "data": {"hyps": [{"id": 1, "text": "H"}], "ev": [], "cells": {}}})
            self.assertEqual(saved["data"]["hyps"][0]["text"], "H")
            self.assertTrue(any(f["id"] == "church" for f in call("geopuzzle_features")))
            for tab in ("p-globe", "p-radar", "p-leaks", "p-labs", "p-ct"):
                self.assertIn(tab, page)
            world = direct.open(urllib.request.Request(base + "/static/world.json",
                                                       headers={"X-Token": tok["t"]})).read()
            self.assertIn(b"Topology", world)
            for doc in ("privacy", "refund", "thirdparty"):
                self.assertTrue(call("legal?doc=" + doc)["text"])
            # выход: старый токен сеанса больше не работает
            call("auth/logout", {})
            with self.assertRaises(urllib.error.HTTPError):
                call("cases")
            tok["t"] = U.TOKEN
            with self.assertRaises(urllib.error.HTTPError):
                call("auth/login", {"username": "tester", "password": "nope"})
            tok["t"] = call("auth/login", {"username": "tester", "password": "Str0ng-pass!"})["token"]
            self.assertIn("ui-test", [c["name"] for c in call("cases")])
            # удаление аккаунта: нужен пароль и слово УДАЛИТЬ, после — пусто
            with self.assertRaises(urllib.error.HTTPError):
                call("auth/delete", {"password": "Str0ng-pass!", "confirm": "нет"})
            self.assertTrue(call("auth/delete", {"password": "Str0ng-pass!", "confirm": "УДАЛИТЬ"})["deleted"])
            tok["t"] = U.TOKEN
            self.assertFalse(call("auth/status")["exists"])
            self.assertFalse(os.path.exists(os.path.join(P.DATA_DIR, "provenio.db")) and U.S.cases())
        finally:
            srv.shutdown()


class PeopleTests(unittest.TestCase):
    """3.0: категория «Файл» и инструменты по email, телефону и ФИО (логика без сети)."""

    @classmethod
    def setUpClass(cls):
        import provenio_people as PP
        cls.PP = PP

    def test_image_names_are_files_not_emails(self):
        html = '<p>ivan@corp.ru logo@2x.png icon@3x.webp</p><a href="mailto:hr@corp.ru">hr</a>' \
               '<a href="https://t.me/+79991234567">chat</a>'
        ents, _ = P.extract_entities(html, "https://site.com")
        self.assertIn(("email", "ivan@corp.ru"), ents)
        self.assertIn(("email", "hr@corp.ru"), ents)
        self.assertIn(("file", "logo@2x.png"), ents)
        self.assertIn(("file", "icon@3x.webp"), ents)
        self.assertFalse(any(t == "account" for t, v in ents), "ссылка на чат по номеру — не аккаунт")
        self.assertIn(("file", "bg@2x.jpg"), P.extract_entities_data({"x": "url(bg@2x.jpg)"}))

    def test_old_png_emails_migrate_to_files(self):
        d = tempfile.mkdtemp(prefix="pv_mig_")
        db, snaps = os.path.join(d, "t.db"), os.path.join(d, "s")
        s = P.Store(db, snaps)
        cid = s.add_case("m")
        s.db.execute("INSERT INTO entities(case_id,type,value) VALUES(?,?,?)", (cid, "email", "logo@2x.png"))
        s.db.execute("INSERT INTO entities(case_id,type,value) VALUES(?,?,?)", (cid, "email", "a@b.com"))
        s.db.commit()
        s.db.close()
        s2 = P.Store(db, snaps)
        rows = {(r["type"], r["value"]) for r in s2.db.execute("SELECT type, value FROM entities WHERE case_id=?", (cid,))}
        self.assertEqual(rows, {("file", "logo@2x.png"), ("email", "a@b.com")})

    def test_all_people_tools_registered_and_in_ui(self):
        import provenio_ui as U
        self.assertGreaterEqual(len(self.PP.PEOPLE_TOOLS), 30)
        for name in self.PP.PEOPLE_TOOLS:
            self.assertIn(name, T.TOOLS)
            self.assertIn('{id:"%s",' % name, U.PAGE, name)

    def test_phone_parsing(self):
        p = self.PP._parse_phone("8 (916) 123-45-67")
        self.assertEqual((p["e164"], p["country"]), ("+79161234567", "Россия"))
        self.assertTrue(p["assumed"])
        p = self.PP._parse_phone("+7 701 123 45 67")
        self.assertEqual((p["country"], self.PP._operator(p), self.PP._ptype(p)), ("Казахстан", "Kcell / Activ", "мобильный"))
        self.assertEqual(self.PP._parse_phone("+998 90 123 45 67")["country"], "Узбекистан")
        self.assertIn("платный", self.PP._ptype(self.PP._parse_phone("8 809 505-00-00")))
        self.assertIn("бесплатный", self.PP._ptype(self.PP._parse_phone("+1 800 555 0100")))
        self.assertEqual(self.PP._operator(self.PP._parse_phone("+375 29 512 34 56")), "МТС")
        self.assertFalse(self.PP._parse_phone("+7 916 123")["valid"])
        with self.assertRaises(ValueError):
            self.PP._parse_phone("12")
        fm = self.PP._formats(self.PP._parse_phone("+79161234567"))
        for f in ("+7 (916) 123-45-67", "89161234567", "8-916-123-45-67", "916 123 45 67"):
            self.assertIn(f, fm)

    def test_phone_text_and_bulk(self):
        r = self.PP.phone_extract("Тел. +7 (916) 123-45-67, 8 701 222 33 44; дата 2024-05-01")
        self.assertEqual(r["Найдено номеров"], 2)
        r = self.PP.phone_bulk("+79161234567\n8 916 123-45-67\nмусор")
        self.assertEqual((r["Уникальных номеров"], r["Дубликатов"], r["Не распознано"]), (1, 1, ["мусор"]))

    def test_dst_and_timezones(self):
        import datetime as dt
        self.assertTrue(self.PP._dst("49", dt.datetime(2026, 7, 1, 12)))
        self.assertFalse(self.PP._dst("49", dt.datetime(2026, 12, 1, 12)))
        self.assertTrue(self.PP._dst("1", dt.datetime(2026, 7, 1, 12)))
        self.assertFalse(self.PP._dst("7", dt.datetime(2026, 7, 1, 12)))
        r = self.PP._local_time(self.PP._parse_phone("+79161234567"), region="Новосибирская обл.")
        self.assertIn("UTC+7", r["Местное время"])

    def test_registry_parser(self):
        rows = self.PP.parse_ru_registry("АВС/ DEF;От;До;Емкость;Оператор;Регион;ИНН\n"
                                         "916;0000000;1999999;2000000;ПАО \"МТС\";г. Москва и Московская область;7740000076\n")
        self.assertEqual(rows, [(916, 0, 1999999, 'ПАО "МТС"', "г. Москва и Московская область")])

    def test_email_logic(self):
        canon, rules = self.PP._normalize("ivan.petrov+shop", "googlemail.com")
        self.assertEqual(canon, "ivanpetrov@gmail.com")
        self.assertEqual(len(rules), 3)
        self.assertEqual(self.PP._normalize("ivan-petrov", "ya.ru")[0], "ivan.petrov@ya.ru")
        self.assertEqual(self.PP._domain_class("mailinator.com")[0], "одноразовая почта")
        self.assertEqual(self.PP._domain_class("duck.com")[0], "алиас-сервис")
        self.assertEqual(self.PP._domain_class("gmail.com")[0], "бесплатный почтовый сервис")
        hints = " ".join(self.PP._local_hints("ivan.petrov1990"))
        self.assertIn("Ivan Petrov", hints)
        self.assertIn("1990", hints)
        self.assertIn("ролевой", " ".join(self.PP._local_hints("support")))
        self.assertEqual(self.PP._provider(["aspmx.l.google.com"]), "Google (Gmail / Workspace)")
        self.assertEqual(self.PP._provider(["mx.yandex.net"]), "Яндекс 360")
        with self.assertRaises(ValueError):
            self.PP._email("not-an-email")
        self.assertEqual(self.PP.email_hashes("A@B.com")["Адрес"]["MD5"], "357a20e8c56e69d6f9734d23ef9517e8")

    def test_pgp_uid_parser(self):
        uid = "Ivan Petrov <ivan@example.com>".encode()
        packet = bytes([0x80 | (13 << 2), len(uid)]) + uid
        armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: x\n\n" + base64.b64encode(packet).decode() + \
                  "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----"
        self.assertEqual(self.PP._pgp_uids(armored), ["Ivan Petrov <ivan@example.com>"])

    def test_ids_and_names(self):
        self.assertEqual(self.PP.imei_check("490154203237518")["Проверка"], "верная")
        self.assertIn("неверная", self.PP.imei_check("490154203237519")["Проверка"])
        self.assertEqual(self.PP.inn_check("7707083893")["Контрольная сумма"], "верна")
        self.assertEqual(self.PP.inn_check("500100732259")["Документ"], "ИНН физлица или ИП (РФ)")
        for serial in range(1, 60):                      # синтетический ИИН: 1 января 1990, мужчина
            body = "9001013" + f"{serial:04d}"
            iin = next((body + str(c) for c in range(10) if self.PP._kz_iin(body + str(c))), None)
            if iin:
                break
        r = self.PP._kz_iin(iin)
        self.assertEqual((r["Дата рождения из ИИН"], r["Пол из ИИН"]), ("1990-01-01", "мужской"))
        t = self.PP.name_translit("Пётр Щукин")
        self.assertEqual(t["Загранпаспорт РФ (ICAO, с 2014)"], "Petr Shchukin")
        self.assertEqual(self.PP.name_translit("Aleksandr Petrov")["Кириллица (предположение)"], "Александр Петров")
        v = self.PP.name_variants("Александр Петров")
        self.assertEqual(v["Фамилия в другом роде"], "Петрова")
        self.assertIn("Саша", v["Уменьшительные и международные"])


class ChainTests(unittest.TestCase):
    """3.3: цепочка расследования — шаги, родители, защита от циклов, журнал аудита, отчёт."""

    def test_chain_steps(self):
        s = new_store()
        c = s.add_case("Цепочка")
        a = s.chain_add(c, "entity", "Email: a@b.ru", ref="5")
        b = s.chain_add(c, "tool", "Gravatar: a@b.ru", note="нашли имя", parent_id=a)
        x = s.chain_add(c, "conclusion", "Это Иван", parent_id=b)
        with self.assertRaises(ValueError):
            s.chain_update(a, parent_id=x)                 # замкнутый круг
        with self.assertRaises(ValueError):
            s.chain_add(c, "магия", "x")
        with self.assertRaises(ValueError):
            s.chain_add(c, "note", "   ")
        other = s.add_case("Другой")
        with self.assertRaises(ValueError):
            s.chain_add(other, "note", "чужой родитель", parent_id=a)
        s.chain_update(x, title="Это Иван Петров", note="подтверждено")
        s.chain_delete(b)                                   # продолжение переходит к предыдущему шагу
        steps = {r["id"]: r for r in s.chain(c)}
        self.assertEqual(steps[x]["parent_id"], a)
        self.assertEqual(steps[x]["title"], "Это Иван Петров")
        acts = [r["action"] for r in s.db.execute("SELECT action FROM audit")]
        for act in ("chain_step_added", "chain_step_updated", "chain_step_deleted"):
            self.assertIn(act, acts)
        self.assertTrue(s.verify_audit()[0])
        html_ = P.chain_report_html(s.chain(c))
        self.assertIn("Цепочка расследования", html_)
        self.assertIn("Это Иван Петров", html_)
        self.assertEqual(P.chain_report_html([]), "")

    def test_chain_api_and_ui(self):
        import provenio_ui as U
        for part in ('data-t="chain"', 'id="p-chain"', "function chainAuto", "chainAuto(e,t,q,fin.saved)", 'id="gside"', 'id="gbar"'):
            self.assertIn(part, U.PAGE)
        cid = U.S.add_case("API цепочки")
        sid = U.api("chain", {}, {"action": "add", "case": cid, "kind": "note", "title": "Начало"})["id"]
        U.api("chain", {}, {"action": "add", "case": cid, "kind": "conclusion", "title": "Вывод", "parent": sid})
        steps = U.api("chain", {"case": [str(cid)]}, {})
        self.assertEqual([(x["kind"], x["parent_id"]) for x in steps], [("note", None), ("conclusion", sid)])


class BatchATests(unittest.TestCase):
    """3.5 (A): новые типы сущностей, копии текста, слияние, метки, отброшенные зацепки в отчёте."""

    def test_new_entity_types(self):
        t = P.text_entities("btc 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, битый 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb, "
                            "eth 0x742d35Cc6634C0532925a3b844Bc454e4438f44e, IBAN GB82 WEST 1234 5698 7654 32, плохой GB00 WEST 1234 5698 7654 32, авто А123ВС77")
        self.assertIn(("wallet", "btc:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), t)
        self.assertNotIn(("wallet", "btc:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"), t)
        self.assertIn(("iban", "GB82WEST12345698765432"), t)
        self.assertFalse(any(v.startswith("GB00") for k, v in t if k == "iban"))
        self.assertIn(("plate", "А123ВС77"), t)
        st_ = P.structured_entities({"Имя": "Linus Torvalds", "Организация": "Linux Foundation", "Место": "Portland, Oregon",
                                     "name": "x", "Имя ": "—"})
        self.assertEqual(st_, {("person", "Linus Torvalds"), ("org", "Linux Foundation"), ("address", "Portland, Oregon")})

    def _page(self, s, c, url, html_):
        dg, fn = s._save_snapshot(html_.encode(), "html")
        sid = s.db.execute("INSERT INTO sources(case_id,url,fetched,status,title,sha256,size,snapshot,kind,ctype) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (c, url, "2026-01-11 10:00:00 UTC", "OK 200", "p", dg, len(html_), fn, "web", "text/html")).lastrowid
        s.db.commit()
        return sid

    def test_copies_do_not_inflate_confidence(self):
        s = new_store()
        c = s.add_case("Копии")
        txt = "<p>" + " ".join(f"слово{i} текст статьи про схему и её участников номер {i}" for i in range(80)) + "</p>"
        a = self._page(s, c, "https://a.example/x", txt)
        b = self._page(s, c, "https://b.example/y", txt.replace("слово5", "СЛОВО5"))
        self.assertEqual(s.source_copies(c), {b: (a, 100)})
        for sid in (a, b):
            s._link_entities(c, sid, {("email", "x@corp.ru")})
        self.assertEqual(s.entities(c)[0]["confidence"], 45, "две копии одного текста = один источник")

    def test_merge_split_marks(self):
        s = new_store()
        c = s.add_case("Слияние")
        a = self._page(s, c, "https://a.example/1", "<p>a</p>")
        b = self._page(s, c, "https://b.example/2", "<p>b</p>")
        s._link_entities(c, a, {("email", "xy@gmail.com")})
        s._link_entities(c, b, {("email", "x.y@gmail.com")})
        ids = {e["value"]: e["id"] for e in s.entities(c)}
        s.merge_entities(c, ids["xy@gmail.com"], ids["x.y@gmail.com"])
        ents = s.entities(c)
        self.assertEqual([(e["value"], len(e["sources"])) for e in ents], [("xy@gmail.com", 2)])
        s.split_entity(s.merges(c)[0]["id"])
        self.assertEqual(sorted((e["value"], len(e["sources"])) for e in s.entities(c)), [("x.y@gmail.com", 1), ("xy@gmail.com", 1)])
        with self.assertRaises(ValueError):
            s.mark(c, "entity", ids["xy@gmail.com"], "магия")
        s.mark(c, "entity", ids["xy@gmail.com"], "discarded", "тестовый ящик")
        self.assertEqual(s.marks(c)[0]["reason"], "тестовый ящик")
        html_ = P.build_report(s, {"id": c, "name": "Слияние", "created": ""})
        self.assertIn("Отброшенные зацепки", html_)
        self.assertIn("тестовый ящик", html_)
        s.mark(c, "entity", ids["xy@gmail.com"], None)
        self.assertEqual(s.marks(c), [])
        self.assertTrue(s.verify_audit()[0])


class UniqueV34Tests(unittest.TestCase):
    """3.4: противоречия в датах, погода на момент съёмки, картинки кейса."""

    def _tool(self, s, c, tool, q, result):
        data = json.dumps({"tool": tool, "query": q, "result": result}).encode()
        dg, fn = s._save_snapshot(data, "json")
        s.db.execute("INSERT INTO sources(case_id,url,fetched,status,title,sha256,size,snapshot,kind,tool,query,ctype) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (c, f"tool://{tool}/{q}", "2026-01-10 10:00:00 UTC", "OK tool", tool,
                                                          dg, len(data), fn, "tool", tool, q, "application/json"))
        s.db.commit()

    def _page(self, s, c, url, html_, fetched="2026-01-11 10:00:00 UTC"):
        dg, fn = s._save_snapshot(html_.encode(), "html")
        s.db.execute("INSERT INTO sources(case_id,url,fetched,status,title,sha256,size,snapshot,kind,ctype) VALUES(?,?,?,?,?,?,?,?,?,?)",
                     (c, url, fetched, "OK 200", "p", dg, len(html_), fn, "web", "text/html"))
        s.db.commit()

    def test_contradictions(self):
        s = new_store()
        c = s.add_case("Даты")
        self._tool(s, c, "rdap", "shop.example", {"events": {"registration": "2025-06-01T00:00:00Z", "expiration": "2027-06-01T00:00:00Z"}})
        self._tool(s, c, "domain_history", "shop.example",
                   {"timeline": [{"date": "2019-03-02 00:00", "event": "Первый снимок в веб-архиве", "source": "Wayback"}]})
        self._page(s, c, "https://shop.example/about", '<meta property="article:published_time" content="2018-05-05T10:00:00Z">')
        self._page(s, c, "https://shop.example/news", '<time datetime="2030-01-01">x</time>')
        kinds = sorted(r["Вид"] for r in P.contradictions(s, c))
        self.assertEqual(kinds, ["Дата из будущего", "Домен сменил владельца", "Страница старше домена"])
        s2 = new_store()
        c2 = s2.add_case("Чисто")
        self._tool(s2, c2, "rdap", "ok.example", {"events": {"registration": "2010-01-01T00:00:00Z", "expiration": "2027-01-01T00:00:00Z"}})
        self._page(s2, c2, "https://ok.example/a", '<meta property="article:published_time" content="2020-05-05T10:00:00Z">')
        self.assertEqual(P.contradictions(s2, c2), [], "окончание регистрации не должно считаться регистрацией")

    def test_russian_date_keys(self):
        self.assertTrue(P._DATE_KEYS.search("Создан"))
        self.assertTrue(P._DATE_KEYS.search("Зарегистрирован"))
        self.assertEqual(P.dates_in({"Создан": "2014-01-06"}), [("Создан", "2014-01-06 00:00")])

    def test_photo_weather(self):
        import provenio_recon as R
        hours = [f"2025-07-15T{h:02d}:00" for h in range(24)]
        fake = {"timezone": "Asia/Almaty", "utc_offset_seconds": 18000,
                "hourly": {"time": hours, "cloud_cover": [100] * 24, "precipitation": [0.0] * 24, "rain": [0.0] * 24,
                           "snowfall": [0.0] * 24, "weather_code": [3] * 24, "temperature_2m": [22.0] * 24, "is_day": [1] * 24,
                           "wind_speed_10m": [5.0] * 24},
                "daily": {"sunrise": ["2025-07-15T04:16"], "sunset": ["2025-07-15T20:23"]}}
        orig = R._json
        R._json = lambda *a, **k: fake
        try:
            r = R.photo_weather({"q": "51.13, 71.43 2025-07-15 14:30"})
        finally:
            R._json = orig
        self.assertEqual(r["Погода"], "пасмурно")
        self.assertTrue(40 < r["Высота солнца, °"] < 62)
        self.assertTrue(any("резких теней" in h for h in r["Что должно быть видно на фото"]))
        night = R._sun_elevation(55.75, 37.62, __import__("datetime").datetime(2025, 12, 21, 20, 0))
        self.assertLess(night, -30)
        with self.assertRaises(ValueError):
            R.photo_weather({"q": "где-то вчера"})

    def test_ui_has_new_analysis(self):
        import provenio_ui as U
        for part in ("function openImageDupes", "function openContradictions", "function graphPlay", 'id="gtr"', '{id:"photo_weather",'):
            self.assertIn(part, U.PAGE)
        cid = U.S.add_case("Пустой для анализа")
        self.assertEqual(U.api("contradictions", {"case": [str(cid)]}, {}), [])
        self.assertEqual(U.api("case_images", {"case": [str(cid)]}, {})["images"], [])


class ReconTests(unittest.TestCase):
    """3.2: проверки защищённости сайтов и разведка — разбор ответов без сети (ответ сервера подменяется)."""

    @classmethod
    def setUpClass(cls):
        import email.message
        import provenio_recon as R
        cls.R = R
        cls.Msg = email.message.Message

    def fake(self, status=200, headers=(), body=""):
        h = self.Msg()
        for k, v in headers:
            h[k] = v
        self.R._req = lambda *a, **k: (status, h, "https://shop.example/", body.encode())

    def tearDown(self):
        import importlib
        importlib.reload(self.R)

    def test_registered_and_in_ui(self):
        import provenio_ui as U
        self.assertGreaterEqual(len(self.R.RECON_TOOLS), 40)
        for name in self.R.RECON_TOOLS:
            self.assertIn(name, T.TOOLS)
            self.assertIn('{id:"%s",' % name, U.PAGE, name)

    def test_cookie_flags(self):
        self.fake(headers=[("Set-Cookie", "sessionid=1; Path=/"), ("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax")])
        r = self.R.cookie_audit("shop.example")
        self.assertEqual(len(r["Cookies"]), 2, "повторяющиеся Set-Cookie не должны теряться")
        self.assertIn("sessionid: нет Secure", r["Итог"])
        self.assertIn("sessionid: сессионная cookie без HttpOnly", r["Итог"])

    def test_csp_weaknesses(self):
        self.fake(headers=[("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com")])
        issues = " ".join(self.R.csp_analyze("shop.example")["Итог"])
        for part in ("unsafe-inline", "cdnjs", "object-src", "base-uri", "frame-ancestors"):
            self.assertIn(part, issues)
        self.fake()
        self.assertEqual(self.R.csp_analyze("shop.example")["CSP"], "нет")

    def test_cors_reflection(self):
        h = self.Msg()
        h["Access-Control-Allow-Origin"] = self.R.EVIL_ORIGIN
        h["Access-Control-Allow-Credentials"] = "true"
        self.R._req = lambda *a, **k: (200, h, "https://shop.example/", b"")
        self.assertIn("критично", " ".join(self.R.cors_check("shop.example")["Итог"]))

    def test_page_audits(self):
        page = """<html><head><meta name="generator" content="WordPress 6.1.1">
        <script src="https://cdn.other.net/lib.js"></script><script src="/app.js"></script>
        <script src="http://ads.example/x.js"></script></head><body>
        <form action="http://shop.example/login" method="get"><input type="password" name="pw"></form>
        <form action="/pay" method="post"><input name="card"></form>
        <script>gtag('config','G-ABCDEF1234');ym(12345678,'init')</script></body></html>"""
        self.fake(headers=[("Server", "nginx/1.18.0")], body=page)
        forms = " ".join(self.R.forms_audit("shop.example")["Итог"])
        self.assertIn("без шифрования", forms)
        self.assertIn("GET", forms)
        self.assertIn("CSRF", forms)
        self.assertEqual(self.R.mixed_content("shop.example")["Итог"], ["скрипты или формы по http: их можно подменить в сети"])
        sri = self.R.sri_check("shop.example")
        self.assertEqual(len(sri["Внешние скрипты и стили"]), 2)
        tp = self.R.third_party("shop.example")
        self.assertIn("G-ABCDEF1234", tp["ID Google"])
        self.assertIn("12345678", tp["ID Метрики"])
        self.assertEqual(self.R.clickjack("shop.example")["Итог"], "сайт можно встроить в iframe на чужой странице")

    def test_offline_utilities(self):
        u = self.R.url_parse("http://paypal.com@xn--pypal-4ve.com/a?next=//evil")
        self.assertEqual(u["Хост"], "xn--pypal-4ve.com")
        self.assertTrue(any("@" in w for w in u["Предупреждения"]))
        ua = self.R.ua_parse("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 Edg/124.0")
        self.assertEqual((ua["Браузер"], ua["Система"]), ("Edge 124.0", "Windows 10/11"))
        self.assertEqual(self.R.ua_parse("curl/8.4.0")["Бот или скрипт"], "да")
        pw = self.R.password_gen("16")
        self.assertTrue(all(len(p) == 16 for p in pw["Пароли"]))
        self.assertEqual(self.R._base_domain("a.b.example.co.uk"), "example.co.uk")
        with self.assertRaises(ValueError):
            self.R.ptr_sweep("10.0.0.0/16")
        with self.assertRaises(ValueError):
            self.R.osv_check("lodash 1.0")
        with self.assertRaises(ValueError):
            self.R.cve_poc("log4j")
        sf = self.R.snowflake("80351110224678912")
        self.assertEqual(sf["Если это Discord"], "2015-08-10 17:26:37 UTC")
        self.assertEqual(self.R.snowflake("1590000000000000000")["Если это X / Twitter"], "2022-11-08 15:15:15 UTC")


class PreserveTests(unittest.TestCase):
    """3.5 (B): MP4/MOV, WARC, видео на странице, архив Telegram, живы ли источники."""

    @staticmethod
    def _atom(t, payload):
        return struct.pack(">I", 8 + len(payload)) + t + payload

    def _mp4(self):
        A = self._atom
        mvhd = A(b"mvhd", b"\0\0\0\0" + struct.pack(">IIII", 3786912000, 3786912060, 1000, 12500) + b"\0" * 80)
        tkhd = A(b"tkhd", b"\0\0\0\0" + b"\0" * 72 + struct.pack(">II", 1920 << 16, 1080 << 16))
        xyz = A(b"\xa9xyz", struct.pack(">HH", 18, 0x15c7) + b"+55.7558+037.6173/")
        keys = A(b"keys", b"\0\0\0\0" + struct.pack(">I", 2) + A(b"mdta", b"com.apple.quicktime.make") +
                 A(b"mdta", b"com.apple.quicktime.model"))
        ilst = A(b"ilst", A(struct.pack(">I", 1), A(b"data", struct.pack(">II", 1, 0) + b"Apple")) +
                 A(struct.pack(">I", 2), A(b"data", struct.pack(">II", 1, 0) + b"iPhone 15 Pro")))
        meta = A(b"meta", A(b"hdlr", b"\0" * 8 + b"mdta" + b"\0" * 12) + keys + ilst)
        moov = A(b"moov", mvhd + A(b"trak", tkhd) + A(b"udta", xyz) + meta)
        return A(b"ftyp", b"qt  \0\0\0\0qt  ") + A(b"mdat", b"\0" * 64) + moov

    def test_mp4_meta(self):
        import provenio_preserve as PR
        data = self._mp4()
        self.assertTrue(PR.is_video(data))
        m = PR.mp4_meta(data)
        self.assertEqual(m["CreationTime"], "2024-01-01 00:00:00 UTC")
        self.assertEqual(m["Duration"], 12.5)
        self.assertEqual((m["ImageWidth"], m["ImageHeight"]), (1920, 1080))
        self.assertEqual((m["Make"], m["Model"]), ("Apple", "iPhone 15 Pro"))
        fm = O.file_meta({"file": base64.b64encode(data).decode(), "filename": "v.mov"})
        self.assertEqual(fm["type"], "Видео MP4 / MOV")
        self.assertEqual((fm["gps"]["lat"], fm["gps"]["lon"]), (55.7558, 37.6173))

    def test_find_videos(self):
        import provenio_preserve as PR
        page = ('<meta property="og:video" content="/v/clip.mp4"><video src="https://cdn.example/a.webm"></video>'
                '<script>{"contentUrl":"https:\\/\\/x.example\\/live.m3u8"}</script>')
        files, streams = PR.find_videos(page, "https://site.example/post/1")
        self.assertEqual(files, ["https://site.example/v/clip.mp4", "https://cdn.example/a.webm"])
        self.assertEqual(streams, ["https://x.example/live.m3u8"])

    def test_warc_export(self):
        import gzip as _gz
        import provenio_preserve as PR
        s = new_store()
        c = s.add_case("Архив")
        dg, fn = s._save_snapshot(b"<html>hello</html>", "html")
        s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (c, "https://a.example/", "https://a.example/", "2026-01-11 10:00:00 UTC",
                                                     "OK 200", "A", dg, 18, fn, "web", "text/html"))
        s.db.commit()
        raw = _gz.decompress(PR.build_warc(s, s.case(c), "3.5.0"))   # склеенные gzip-члены читаются подряд
        self.assertEqual(raw.count(b"WARC/1.1\r\n"), 3)
        self.assertIn(b"WARC-Target-URI: https://a.example/", raw)
        self.assertIn(b"WARC-Date: 2026-01-11T10:00:00Z", raw)
        self.assertIn(b"Content-Length: 18\r\n\r\n<html>hello</html>", raw)

    def test_telegram_posts_parser(self):
        import provenio_preserve as PR
        html_ = ('<div class="tgme_widget_message_wrap"><div data-post="chan/12">'
                 '<div class="tgme_widget_message_forwarded_from_name">Источник</div>'
                 '<div class="tgme_widget_message_text js-message_text">Привет<br>мир https://x.example</div>'
                 '<span class="tgme_widget_message_views">1.2K</span><time datetime="2026-01-02T03:04:05+00:00"></time></div>')
        p = PR._tg_posts(html_)[0]
        self.assertEqual((p["id"], p["num"], p["views"], p["forwarded_from"]), ("chan/12", 12, "1.2K", "Источник"))
        self.assertEqual(p["text"], "Привет\nмир https://x.example")

    def test_alive_verdicts(self):
        import urllib.error
        import provenio_preserve as PR
        old = T._get

        def fake(url, **kw):
            if "gone" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            if "soft" in url:
                return 200, {}, url, b"<title>Page not found</title>"
            return 200, {}, url, b"<title>Ok</title>"
        T._get = fake
        try:
            self.assertEqual(PR.check_alive("https://gone.example/a")["verdict"], "удалена")
            self.assertEqual(PR.check_alive("https://soft.example/a")["verdict"], "похоже, удалена")
            self.assertEqual(PR.check_alive("https://ok.example/a")["verdict"], "жива")
        finally:
            T._get = old


class ReportProtocolTests(unittest.TestCase):
    """3.5 (C): Berkeley Protocol, журнал передачи, журнал ИИ, скрытие данных, DOCX, презентация."""

    def _case(self):
        s = new_store()
        c = s.add_case("Протокол")
        dg, fn = s._save_snapshot(b"<p>ivan.petrov@mail.example +7 916 123-45-67</p>", "html")
        sid = s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype,ctx) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (c, "https://a.example/", "https://a.example/", "2026-01-11 10:00:00 UTC",
                                                              "OK 200", "A", dg, 40, fn, "web", "text/html",
                                                              json.dumps(P.collection_context(), ensure_ascii=False))).lastrowid
        s.db.commit()
        s._link_entities(c, sid, {("email", "ivan.petrov@mail.example"), ("person", "Иван Петров")})
        s.db.commit()
        return s, c, sid

    def test_collection_context(self):
        ctx = P.collection_context()
        self.assertIn("Сеть", ctx)
        self.assertTrue(ctx["Программа"].startswith("Provenio"))

    def test_berkeley_auto_and_manual(self):
        import provenio_report as RP
        s, c, sid = self._case()
        b = RP.berkeley(s, c)
        st_ = {it["key"]: it["state"] for sec in b["sections"] for it in sec["items"]}
        self.assertEqual((st_["hash"], st_["context"], st_["audit"], st_["custody"]), ("done", "done", "done", "todo"))
        s.custody_add(c, "Аналитик", "Редактор", "пакет доказательств", "лично", "ab" * 32)
        s.kv_set(c, "berkeley", {"legal": True, "media": "na"})
        b2 = RP.berkeley(s, c)
        st2 = {it["key"]: it["state"] for sec in b2["sections"] for it in sec["items"]}
        self.assertEqual((st2["custody"], st2["legal"], st2["media"]), ("done", "done", "na"))
        self.assertEqual(b2["total"], b["total"] - 1)
        with self.assertRaises(ValueError):
            s.custody_add(c, "", "Кому", "что", "")

    def test_ai_log_hashes(self):
        import hashlib
        s, c, _ = self._case()
        lid = s.ai_log_add(c, "Anthropic", "claude-opus-5-5", "Сводка", "запрос", "ответ")
        x = s.ai_logs(c)[0]
        self.assertEqual(x["prompt_sha"], hashlib.sha256("запрос".encode()).hexdigest())
        self.assertEqual(x["reviewed"], 0)
        s.ai_log_review(lid)
        self.assertEqual(s.ai_logs(c)[0]["reviewed"], 1)

    def test_redacted_report(self):
        import provenio_report as RP
        s, c, _ = self._case()
        full = RP.full_report(s, s.case(c))
        self.assertIn("ivan.petrov@mail.example", full)
        self.assertIn("Berkeley Protocol", full)
        red = RP.full_report(s, s.case(c), redact=True)
        self.assertNotIn("ivan.petrov@mail.example", red)
        self.assertNotIn("Иван Петров", red)
        self.assertIn("i•••@mail.example", red)
        self.assertIn("И. П.", red)
        self.assertNotIn("123-45-67", RP.redact_html(s, c, "тел. +7 916 123-45-67"))

    def test_docx_and_slides(self):
        import xml.dom.minidom
        import provenio_report as RP
        s, c, sid = self._case()
        s.chain_add(c, "source", "Нашли страницу", ref=str(sid))
        s.chain_add(c, "conclusion", "Это один человек", note="две независимые копии")
        for brief in (False, True):
            z = zipfile.ZipFile(io.BytesIO(RP.build_docx(s, s.case(c), brief=brief)))
            self.assertIn("[Content_Types].xml", z.namelist())
            doc = z.read("word/document.xml").decode("utf-8")
            xml.dom.minidom.parseString(doc)
            self.assertIn("Это один человек", doc)
        red = zipfile.ZipFile(io.BytesIO(RP.build_docx(s, s.case(c), redact=True))).read("word/document.xml").decode()
        self.assertNotIn("ivan.petrov@mail.example", red)
        xml.dom.minidom.parseString(red)
        sl = RP.build_slides(s, s.case(c)).decode("utf-8")
        self.assertEqual(sl.count("<section>"), 3)
        self.assertIn("Шаг 2 из 2", sl)


class MediaCheckTests(unittest.TestCase):
    """3.5 (D): признаки ИИ, C2PA, размеры кадра, горизонт, карточка 5W."""

    @staticmethod
    def _png(w, h, texts=()):
        import zlib as _z
        def chunk(t, d):
            return struct.pack(">I", len(d)) + t + d + struct.pack(">I", _z.crc32(t + d) & 0xffffffff)
        raw = b"".join(b"\0" + b"\0" * w * 3 for _ in range(h))
        body = chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        for k, v in texts:
            body += chunk(b"tEXt", k.encode() + b"\0" + v.encode())
        return b"\x89PNG\r\n\x1a\n" + body + chunk(b"IDAT", _z.compress(raw)) + chunk(b"IEND", b"")

    def test_png_parameters_is_strong_signal(self):
        import provenio_media as M
        png = self._png(64, 64, [("parameters", "a cat, Steps: 30, Sampler: Euler a, Model: sdxl_base")])
        self.assertEqual(M.png_text(png)["parameters"][:5], "a cat")
        self.assertEqual(M.image_size(png), (64, 64))
        r = M.ai_image_signals({"file": base64.b64encode(png).decode(), "filename": "x.png"})
        self.assertEqual(r["Вывод"], "есть явные метки ИИ-генерации")
        plain = M.ai_image_signals({"file": base64.b64encode(self._png(30, 20)).decode(), "filename": "y.png"})
        self.assertEqual(plain["Вывод"], "явных признаков генерации нет")
        sized = M.ai_image_signals({"file": base64.b64encode(self._png(1024, 1024)).decode(), "filename": "z.png"})
        self.assertEqual(sized["Вывод"], "только косвенные признаки — нужна ручная проверка")

    def test_c2pa_and_iptc(self):
        import provenio_media as M
        blob = b"....jumb....c2pa....claim_generator" + bytes([0x60 + 17]) + b"Adobe_Firefly/2.0kc2pa.created....digitalSourceType/trainedAlgorithmicMedia"
        info = M.c2pa_info(blob)
        self.assertEqual(info["Создан программой"], "Adobe_Firefly/2.0")
        self.assertEqual(info["Тип источника"], "trainedAlgorithmicMedia")
        self.assertIn("created", info["Действия"])
        self.assertIsNone(M.c2pa_info(b"plain jpeg bytes"))

    def test_horizon_geometry(self):
        import urllib.parse
        import provenio_media as M
        old = T._get_json

        def fake(url, **kw):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            lats = [float(x) for x in q["latitude"][0].split(",")]
            # гора 2000 м строго к югу от точки, всё остальное — равнина 500 м
            return {"elevation": [2000.0 if la < 43.19 and abs(lo - 76.95) < 0.002 else 500.0
                                  for la, lo in zip(lats, [float(x) for x in q["longitude"][0].split(",")])]}
        T._get_json = fake
        try:
            h = M.horizon({"q": "43.24, 76.95 азимут 180"})
        finally:
            T._get_json = old
        top = max(h["profile"], key=lambda x: x["Угол, °"])
        self.assertEqual(top["Азимут"], 180)
        self.assertGreater(top["Угол, °"], 10)
        self.assertEqual(len(h["profile"]), 36)
        self.assertTrue(all(abs(x["Азимут"] - 180) <= 30 for x in h["В направлении съёмки (±30°)"]))

    def test_media_card(self):
        import provenio_media as M
        import provenio_report as RP
        s = new_store()
        c = s.add_case("Медиа")
        M.media_card_set(s, c, 5, "where", status="ok", note="совпал горизонт")
        M.media_card_set(s, c, 5, "when", status="bad")
        self.assertEqual(M.media_cards(s, c)["5"]["where"], {"status": "ok", "note": "совпал горизонт"})
        with self.assertRaises(ValueError):
            M.media_card_set(s, c, 5, "how", status="ok")
        self.assertIn("Карточки проверки медиа", RP.report_extras(s, s.case(c)))
        self.assertEqual(M._parse_point_date("50.45, 30.52 2024-03-10")[2].isoformat(), "2024-03-10")


class AnalysisTests(unittest.TestCase):
    """3.5 (E): вес выводов, ICD 203, стилометрия, ритм двух аккаунтов, искажения."""

    def _src(self, s, c, url, rel=3):
        dg, fn = s._save_snapshot(url.encode(), "html")
        sid = s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype,reliability) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (c, url, url, "2026-01-11 10:00:00 UTC", "OK 200", url, dg, 9, fn,
                                                              "web", "text/html", rel)).lastrowid
        s.db.commit()
        return sid

    def test_conclusion_weight_grows_with_independent_sources(self):
        import provenio_analysis as AN
        s = new_store()
        c = s.add_case("Вес")
        a = self._src(s, c, "https://a.example/1", 4)
        st1 = s.chain_add(c, "source", "Страница A", ref=str(a))
        con = s.chain_add(c, "conclusion", "Скорее всего это один человек", parent_id=st1)
        w1 = AN.conclusion_weights(s, c)[str(con)]
        self.assertEqual(w1["Независимых опор"], 1)
        self.assertTrue(any("одного сайта" in x for x in w1["Слабые места"]))
        self.assertEqual(w1["Расплывчатые слова"][0]["Слово"], "скорее всего")
        b = self._src(s, c, "https://b.example/2", 4)
        st2 = s.chain_add(c, "source", "Страница B", ref=str(b), parent_id=st1)
        con2 = s.chain_add(c, "conclusion", "Это один человек", parent_id=st2)
        w2 = AN.conclusion_weights(s, c)[str(con2)]
        self.assertEqual(w2["Независимых опор"], 2)
        self.assertGreater(w2["Вес"], w1["Вес"])
        s.mark(c, "source", b, "discarded", "подделка")
        self.assertLess(AN.conclusion_weights(s, c)[str(con2)]["Вес"], w2["Вес"])
        AN.set_icd(s, c, con2, p="p55", conf="mid")
        self.assertEqual(AN.conclusion_weights(s, c)[str(con2)]["Формулировка"], "Вероятно (55–80%), уверенность умеренная")
        with self.assertRaises(ValueError):
            AN.set_icd(s, c, con2, p="p99")
        import provenio_report as RP
        self.assertIn("Выводы: вероятность и вес", RP.report_extras(s, s.case(c)))

    def test_stylometry(self):
        import provenio_analysis as AN
        a = ("Ну вот опять... Я же говорил, что так будет)) Никто не слушает, все делают по-своему... "
             "Ладно, завтра посмотрим, что выйдет)) ") * 12
        b = ("Ну вот и всё... Я же предупреждал, что так выйдет)) Опять никто не слушал, каждый по-своему... "
             "Ладно, посмотрим завтра, что получится)) ") * 12
        c = ("Уважаемые коллеги! Сообщаем, что заседание комиссии переносится на четверг. "
             "Просим подтвердить участие до среды. С уважением, секретариат. ") * 12
        r = AN.stylometry({"q": f"# A\n{a}\n---\n# B\n{b}\n---\n# C\n{c}"})
        top = r["Сравнение"][0]
        self.assertEqual(top["Тексты"], "A ↔ B")
        self.assertGreater(top["Сходство, %"], r["Сравнение"][-1]["Сходство, %"] + 15)
        with self.assertRaises(ValueError):
            AN.stylometry({"q": "один текст"})

    def test_rhythm_compare(self):
        import datetime as dt_mod
        import provenio_analysis as AN
        base = dt_mod.datetime(2025, 3, 1, 9, 0)
        a = "\n".join((base + dt_mod.timedelta(days=d, hours=h)).strftime("%Y-%m-%d %H:%M") for d in range(15) for h in (0, 3, 6))
        b = "\n".join((base + dt_mod.timedelta(days=d, hours=h, minutes=4)).strftime("%Y-%m-%d %H:%M") for d in range(15) for h in (0, 3, 6))
        r = AN.rhythm_compare({"q": f"# A\n{a}\n---\n# B\n{b}"})
        self.assertGreaterEqual(r["Сходство по часам, %"], 95)
        self.assertEqual(r["Одновременных (разница < 1 мин)"], 0)
        self.assertEqual(r["Ответов друг другу в пределах 10 минут"], 45)
        self.assertTrue(r["Вывод"].startswith("ритм почти совпадает"))
        self.assertEqual(len(AN._times("1700000000 и 2025-01-01T10:00:00+03:00")), 2)

    def test_bias_signals(self):
        import provenio_analysis as AN
        s = new_store()
        c = s.add_case("Искажения")
        r = AN.bias_check(s, c)
        sig = {x["key"]: x["Сигнал"] for x in r["items"]}
        self.assertTrue(sig["confirmation"])
        self.assertTrue(sig["alternatives"])
        r2 = AN.bias_set(s, c, "confirmation", answer="ok", note="искали опровержения в архивах")
        it = next(x for x in r2["items"] if x["key"] == "confirmation")
        self.assertEqual((it["Ответ"], it["Заметка"]), ("ok", "искали опровержения в архивах"))
        with self.assertRaises(ValueError):
            AN.bias_set(s, c, "nope", answer="ok")


class OpsecLangTests(unittest.TestCase):
    """3.5 (F): SOCKS5/Tor, транслитерация, язык, перевод без сервиса, легенды, проверка анонимности."""

    def test_socks5_handler_relays_http(self):
        import urllib.request
        import socket as _s
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "5")
                self.end_headers()
                self.wfile.write(b"hello")

            def log_message(self, *a):
                pass
        web = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        seen = {}
        lst = _s.socket()
        lst.bind(("127.0.0.1", 0))
        lst.listen(1)

        def socks():
            c, _ = lst.accept()
            c.recv(3)
            c.sendall(b"\x05\x00")
            hdr = c.recv(4)
            n = c.recv(1)[0] if hdr[3] == 3 else 0
            seen["host"] = c.recv(n).decode()
            port = struct.unpack(">H", c.recv(2))[0]
            up = _s.create_connection(("127.0.0.1", port))
            c.sendall(b"\x05\x00\x00\x01" + bytes(4) + b"\x00\x00")

            def pipe(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        b.sendall(d)
                except OSError:
                    pass
            threading.Thread(target=pipe, args=(up, c), daemon=True).start()
            pipe(c, up)
        threading.Thread(target=socks, daemon=True).start()
        proxy = f"socks5h://127.0.0.1:{lst.getsockname()[1]}"
        op = urllib.request.build_opener(*T.proxy_handlers(proxy))
        with op.open(f"http://localhost:{web.server_address[1]}/x", timeout=10) as r:
            self.assertEqual(r.read(), b"hello")
        self.assertEqual(seen["host"], "localhost")      # имя разрешил прокси: утечки DNS нет
        web.shutdown()
        self.assertTrue(T.is_socks("socks5://1.2.3.4:9050"))
        self.assertFalse(T.is_socks("http://1.2.3.4:8080"))

    def test_translit_world(self):
        import provenio_opsec as O
        v = O.translit_world({"q": "Иван Щукин"})["Для поиска (все варианты)"]
        self.assertIn("Ivan Shchukin", v)
        self.assertIn("Iwan Szczukin", v)
        self.assertIn("Aqjol Särsenov", O.translit_world({"q": "Ақжол Сәрсенов"})["Для поиска (все варианты)"])
        self.assertIn("Ketevan Beridze", O.translit_world({"q": "ქეთევან ბერიძე"})["Для поиска (все варианты)"])
        self.assertIn("Kim Minjun", O.translit_world({"q": "김민준"})["Для поиска (все варианты)"])
        self.assertIn("Mohammed Ali", O.translit_world({"q": "محمد علي"})["Для поиска (все варианты)"])
        self.assertEqual(O.translit_world({"q": "さくら"})["Варианты"]["Хэпбёрн"], "Sakura")
        self.assertEqual(O.translit_world({"q": "王伟"})["Варианты"]["Пиньинь (фамилия + имя)"], "Wang Wei")

    def test_lang_detect(self):
        import provenio_opsec as O
        cases = {"Це український текст, і він не дуже довгий": "uk", "Бұл қазақ тіліндегі мәтін және ол ұзын емес": "kk",
                 "Это просто текст на русском языке, и он не длинный": "ru", "این یک متن فارسی است که طولانی نیست": "fa",
                 "This is an English text and it is not long at all": "en", "Dies ist ein deutscher Text und er ist nicht lang": "de"}
        for t, code in cases.items():
            self.assertEqual(O.detect_lang(t)[0][0], code, t)

    def test_translate_without_service_gives_links(self):
        import provenio_opsec as O
        old = P.load_settings
        P.load_settings = lambda: {"keys": {}, "proxy": ""}
        try:
            r = O.translate({"q": "en: Привет, мир"})
        finally:
            P.load_settings = old
        self.assertEqual(r["На язык"], "английский")
        self.assertIn("translate.google.com", r["Google Переводчик"])

    def test_puppets_no_passwords(self):
        import provenio_opsec as O
        s = new_store()
        c = s.add_case("Легенды")
        lst = O.puppet_save(s, {"name": "Анна", "platform": "VK", "handle": "anna_k"})
        pid = lst[0]["id"]
        with self.assertRaises(ValueError):
            O.puppet_save(s, {"name": "Б", "platform": "X", "notes": "пароль: 12345"})
        O.puppet_use(s, pid, c, "смотрела профили")
        x = O.puppets(s)[0]
        self.assertEqual((x["used"][0]["case_name"], x["used"][0]["what"]), ("Легенды", "смотрела профили"))
        self.assertTrue(any(r["action"] == "puppet_used" for r in s.db.execute("SELECT action FROM audit")))
        self.assertEqual(O.puppet_delete(s, pid), [])

    def test_opsec_check_detects_proxy_leak(self):
        import provenio_opsec as O
        old_ip, old_ls = O._ip_via, P.load_settings
        O._ip_via = lambda handlers, timeout=20: {"IP": "203.0.113.5", "IsTor": False}
        P.load_settings = lambda: {"keys": {}, "proxy": "socks5://127.0.0.1:9050", "stealth_ua": True}
        try:
            r = O.opsec_check()
        finally:
            O._ip_via, P.load_settings = old_ip, old_ls
        self.assertEqual(r["Итог"], "есть риски")
        self.assertTrue(any("не скрывает" in w for w in r["Предупреждения"]))
        self.assertTrue(any("socks5h" in w for w in r["Предупреждения"]))


class CorpMoneyTests(unittest.TestCase):
    """3.5 (G): санкции, реестр компаний, крипта, история OSM."""

    def test_sanctions_local_lists(self):
        import provenio_corp as C
        d = tempfile.mkdtemp()
        old_dir, old_cache = C.LISTS_DIR, dict(C._CACHE)
        C.LISTS_DIR = d
        C._CACHE.clear()
        with open(os.path.join(d, "ofac_sdn.csv"), "w", encoding="latin-1") as f:
            f.write('36,"PUTIN, Vladimir Vladimirovich","individual","RUSSIA-EO14024",-0-,-0-,-0-,-0-,-0-,-0-,-0-,"DOB 07 Oct 1952"\n'
                    '37,"ACME TRADING LLC","-0-","SDGT",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n')
        with open(os.path.join(d, "ofac_alt.csv"), "w", encoding="latin-1") as f:
            f.write('37,1,"aka","ACME TRADE CO"\n')
        with open(os.path.join(d, "un_consolidated.xml"), "w", encoding="utf-8") as f:
            f.write("<CONSOLIDATED_LIST><INDIVIDUALS><INDIVIDUAL><FIRST_NAME>IVAN</FIRST_NAME><SECOND_NAME>PETROV</SECOND_NAME>"
                    "<UN_LIST_TYPE>DPRK</UN_LIST_TYPE><REFERENCE_NUMBER>KPi.1</REFERENCE_NUMBER><INDIVIDUAL_ALIAS><ALIAS_NAME>I. PETROFF</ALIAS_NAME>"
                    "</INDIVIDUAL_ALIAS></INDIVIDUAL></INDIVIDUALS><ENTITIES/></CONSOLIDATED_LIST>")
        try:
            r = C.sanctions({"q": "Владимир Путин"})
            self.assertEqual(r["Совпадения"][0]["Имя"], "PUTIN, Vladimir Vladimirovich")
            self.assertEqual(r["Совпадения"][0]["Совпадение, %"], 100)
            self.assertEqual(C.sanctions({"q": "acme trade co"})["Совпадения"][0]["Программа"], "SDGT")
            self.assertEqual(C.sanctions({"q": "Иван Петров"})["Совпадения"][0]["Список"], "Совбез ООН")
            self.assertEqual(C.sanctions({"q": "Совсем Другой Человек"})["Найдено"], 0)
        finally:
            C.LISTS_DIR = old_dir
            C._CACHE.clear()
            C._CACHE.update(old_cache)

    def test_btc_common_input_cluster(self):
        import provenio_corp as C
        me = "bc1qmeaddress0000000000000000000000000"
        txs = [{"txid": "a", "status": {"block_time": 1700000000},
                "vin": [{"prevout": {"scriptpubkey_address": me, "value": 5000}}, {"prevout": {"scriptpubkey_address": "bc1qtwin", "value": 5000}}],
                "vout": [{"scriptpubkey_address": "bc1qshop", "value": 9000}]},
               {"txid": "b", "status": {"block_time": 1690000000},
                "vin": [{"prevout": {"scriptpubkey_address": "bc1qpayer", "value": 7000}}],
                "vout": [{"scriptpubkey_address": me, "value": 6000}]}]
        old = T._get_json

        def fake(url, **kw):
            if url.endswith("/txs"):
                return txs
            return {"chain_stats": {"funded_txo_sum": 6000, "spent_txo_sum": 5000, "tx_count": 2}}
        T._get_json = fake
        try:
            r = C.crypto_trace({"q": "btc:" + me})
        finally:
            T._get_json = old
        self.assertEqual(r["Вероятно тот же владелец (общие входы)"][0]["Адрес"], "bc1qtwin")
        self.assertEqual(r["Куда уходили деньги"][0]["Адрес"], "bc1qshop")
        self.assertEqual(r["Откуда приходили деньги"][0]["Адрес"], "bc1qpayer")
        self.assertEqual(r["Баланс, BTC"], 0.00001)
        with self.assertRaises(ValueError):
            C.crypto_trace({"q": "не адрес"})

    def test_company_uk_flags(self):
        import provenio_corp as C
        old_key, old_ch = T.key, C._ch
        T.key = lambda n: "k" if n == "companies_house" else ""

        def ch(path, key):
            if path.startswith("/company/01234567/officers"):
                return {"items": [{"name": "NOMINEE, John", "officer_role": "director", "appointed_on": "2020-01-01",
                                   "links": {"officer": {"appointments": "/officers/x/appointments"}}}]}
            if path.startswith("/officers/x/appointments"):
                return {"total_results": 312}
            if path.endswith("persons-with-significant-control"):
                return {"items": [{"name": "Ivan Petrov", "kind": "individual-person-with-significant-control",
                                   "natures_of_control": ["ownership-of-shares-75-to-100-percent"]}]}
            if path.startswith("/advanced-search"):
                return {"hits": 1800}
            return {"company_name": "SHELL LTD", "company_status": "active", "registered_office_address": {"postal_code": "N1 7GU"}}
        C._ch = ch
        try:
            r = C.company_uk({"q": "01234567"})
        finally:
            T.key, C._ch = old_key, old_ch
        self.assertEqual(r["Организация"], "SHELL LTD")
        self.assertTrue(any("массовый" in f for f in r["Признаки риска"]))
        self.assertTrue(any("312 назначений" in f for f in r["Признаки риска"]))
        self.assertIn({"from": "Ivan Petrov", "to": "SHELL LTD", "role": "владелец: доля 75–100%"}, r["Связи"])
        self.assertIn(("person", "Ivan Petrov"), P.extract_entities_data(r))

    def test_osm_history_diff(self):
        import provenio_corp as C
        old = C._osm
        C._osm = lambda url: {"elements": [
            {"version": 1, "timestamp": "2020-01-01T00:00:00Z", "user": "a", "changeset": 1, "tags": {"name": "Склад"}, "nodes": [1, 2, 3]},
            {"version": 2, "timestamp": "2024-05-01T00:00:00Z", "user": "b", "changeset": 2, "tags": {"name": "Школа", "amenity": "school"},
             "nodes": [1, 2, 3, 4]}]}
        try:
            r = C.osm_history({"q": "way/77"})
        finally:
            C._osm = old
        last = r["История (новые сверху)"][0]
        self.assertIn("name: Склад → Школа", last["Изменения"])
        self.assertIn("+amenity=school", last["Изменения"])
        self.assertIn("точек контура: 3 → 4", last["Изменения"])
        self.assertEqual((r["Версий"], r["Авторов правок"]), (2, 2))


class TeamTests(unittest.TestCase):
    """3.5 (H): Ed25519, подписанный пакет кейса, «четыре глаза», наблюдения, планы, режим проверяющего."""

    def test_ed25519_rfc8032_vector(self):
        import provenio_team as TM
        sec = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub = TM.ed_public(sec)
        self.assertEqual(pub.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = TM.ed_sign(sec, b"")
        self.assertEqual(sig.hex(), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb882"
                                    "1590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(TM.ed_verify(pub, b"", sig))
        self.assertFalse(TM.ed_verify(pub, b"x", sig))

    def _case(self, s, name="Пакет"):
        c = s.add_case(name)
        dg, fn = s._save_snapshot(b"<p>alice@example.org</p>", "html")
        sid = s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (c, "https://a.example/", "https://a.example/", "2026-01-11 10:00:00 UTC",
                                                            "OK 200", "A", dg, 24, fn, "web", "text/html")).lastrowid
        s._link_entities(c, sid, {("email", "alice@example.org")})
        s.db.commit()
        st = s.chain_add(c, "source", "Страница", ref=str(sid))
        s.chain_add(c, "conclusion", "Почта принадлежит Алисе", parent_id=st)
        return c, sid

    def test_package_roundtrip_and_tamper(self):
        import provenio_team as TM
        s = new_store()
        c, sid = self._case(s)
        blob = TM.build_package(s, s.case(c), "Аналитик")
        chk = TM.check_package(blob)
        chk.pop("_z")
        self.assertTrue(chk["Можно доверять"])
        self.assertTrue(chk["Это ваш ключ"])
        r = TM.import_package(s, blob)
        nc = r["Кейс в Provenio"]
        self.assertEqual(r["Добавлено источников"], 1)
        self.assertEqual([e["value"] for e in s.entities(nc)], ["alice@example.org"])
        self.assertEqual(len(s.chain(nc)), 2)
        r2 = TM.import_package(s, blob, into_case=nc)          # повторное слияние не задваивает
        self.assertEqual((r2["Добавлено источников"], r2["Уже были"]), (0, 1))
        z_in = zipfile.ZipFile(io.BytesIO(blob))
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            for n in z_in.namelist():
                d = z_in.read(n)
                if n == "case.json":
                    d = d.replace(b"alice@example.org", b"mallory@example.org")
                z.writestr(n, d)
        bad = TM.check_package(out.getvalue())
        self.assertFalse(bad["Можно доверять"])
        self.assertIn("case.json", bad["Изменённые файлы"])
        with self.assertRaises(ValueError):
            TM.import_package(s, out.getvalue())

    def test_four_eyes_in_weights_and_report(self):
        import provenio_analysis as AN
        import provenio_report as RP
        import provenio_team as TM
        s = new_store()
        c, _ = self._case(s)
        step = next(x["id"] for x in s.chain(c) if x["kind"] == "conclusion")
        with self.assertRaises(ValueError):
            TM.review_set(s, c, step, "confirmed", "")
        TM.review_set(s, c, step, "disputed", "Борис", "нужен второй источник")
        w = AN.conclusion_weights(s, c)[str(step)]["Проверка"]
        self.assertEqual((w["status"], w["by"]), ("disputed", "Борис"))
        self.assertIn("возразил Борис", RP.report_extras(s, s.case(c)))

    def test_watch_reports_only_new_items(self):
        import provenio_team as TM
        s = new_store()
        c = s.add_case("Наблюдение")
        state = {"items": ["github.com/alice"]}
        T.TOOLS["_fake_watch"] = lambda p: {"found": list(state["items"])}
        try:
            lst = TM.watch_set(s, c, "_fake_watch", "alice", 60)
            w = lst[0]
            self.assertEqual(TM.watch_run(s, w), [])                 # первый запуск — запоминает
            state["items"].append("vk.com/alice")
            self.assertEqual(TM.watch_run(s, w), ["vk.com/alice"])
            self.assertTrue(any("vk.com/alice" in n["text"] for n in s.db.execute("SELECT text FROM notifications")))
        finally:
            T.TOOLS.pop("_fake_watch", None)

    def test_taskbooks_and_reviewer_rules(self):
        import provenio_team as TM
        import provenio_ui as U
        s = new_store()
        c = s.add_case("План")
        st_ = TM.taskbook_mark(s, c, "photo", 1, True)
        self.assertTrue(next(b for b in st_ if b["id"] == "photo")["steps"][1]["done"])


class InterfaceLangThemeTests(unittest.TestCase):
    """3.6: язык интерфейса и светлая/тёмная тема."""

    def test_prefs_saved_without_touching_keys(self):
        import provenio_ui as U
        st = P.load_settings()
        st["keys"]["shodan"] = "abcd1234"
        P.save_settings(st)
        out = U.save_prefs({"lang": "en", "theme": "light"})
        self.assertEqual((out["lang"], out["theme"]), ("en", "light"))
        st2 = P.load_settings()
        self.assertEqual((st2["ui_lang"], st2["theme"], st2["keys"]["shodan"]), ("en", "light", "abcd1234"))
        with self.assertRaises(ValueError):
            U.save_prefs({"lang": "xx"})
        with self.assertRaises(ValueError):
            U.save_prefs({"theme": "neon"})
        U.save_prefs({"lang": "", "theme": "dark"})

    def test_language_packs_are_valid(self):
        import provenio_ui as U
        self.assertEqual(U.lang_pack("ru"), b"{}")
        codes = [c for c in U.available_langs() if c != "ru"]
        self.assertTrue({"en", "es", "fr", "pt"} <= set(codes), codes)
        run = re.compile(r"[А-Яа-яЁё][А-Яа-яЁё ,;«»()\-–—]*[А-Яа-яЁё»)]|[А-Яа-яЁё]")
        for c in codes:
            d = json.loads(U.lang_pack(c))
            self.assertGreater(len(d), 3000, c)
            for k in ("Настройки", "Кейсы", "Источники", "Сущности"):
                self.assertIn(k, d, c)
            self.assertNotIn("Настройки", d.values())
        en = json.loads(U.lang_pack("en"))
        self.assertEqual(en["Граф"], "Graph")
        self.assertEqual(en["Тема"], "Theme")
        # фрагменты с числами переводятся «прогонами»: каждый прогон должен быть в словаре
        self.assertTrue(all(r in en for r in run.findall("Кейс 1 из 5")))
        # RUN в странице и в скрипте обновления словарей — одно и то же выражение
        self.assertIn(r"RUN=/[А-Яа-яЁё][А-Яа-яЁё ,;«»()\-–—]*[А-Яа-яЁё»)]|[А-Яа-яЁё]/g", U.PAGE)

    def test_page_has_light_theme_and_language_hooks(self):
        import provenio_ui as U
        self.assertIn(":root[data-theme=light]{", U.PAGE)
        self.assertIn("@media (prefers-color-scheme:light){:root[data-theme=system]{", U.PAGE)
        self.assertNotIn("/*LIGHT*/", U.PAGE)
        self.assertIn('data-theme="__THEME__"', U.PAGE)
        self.assertIn('.filter(l=>"__AVAIL__"', U.PAGE)
        for s in ('id="stheme"', 'langSelect("slang")', 'langSelect("alang","alang")', "function setLang(", "function setTheme("):
            self.assertIn(s, U.PAGE)
        css = U.PAGE.split("<style>")[1].split("</style>")[0]
        self.assertNotIn("rgba(13,13,13", css)          # полупрозрачные панели берут цвет из темы
        self.assertEqual({c for c, _ in U.LANGS} >= {"ru", "en", "es", "de", "fr", "zh", "ar"}, True)


class MindsTests(unittest.TestCase):
    """3.9 (партия 3): живые выводы, слепая проверка, часовой пояс, ферма, белые пятна, послужной список."""

    def _web(self, s, c, url, body, parent=None, status="OK 200"):
        dg, fn = s._save_snapshot(body.encode(), "html")
        sid = s.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype,parent_id) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (c, url, url, "2026-01-11 10:00:00 UTC", status, "A", dg, len(body), fn,
                                                               "web", "text/html", parent)).lastrowid
        s.db.commit()
        return sid

    def test_living_conclusion_weakens(self):
        import provenio_minds as MD
        s = new_store()
        c = s.add_case("Живые")
        a = self._web(s, c, "https://a.example/p", "<p>офис в Котке</p>")
        st = s.chain_add(c, "source", "страница", ref=str(a))
        con = s.chain_add(c, "conclusion", "Офис в Котке", parent_id=st)
        self.assertEqual(MD.living(s, c)[str(con)]["Состояние"], "держится")
        MD.living_scan(s)
        self._web(s, c, "https://a.example/p", "<p>офис в Хельсинки</p>", parent=a)
        lv = MD.living(s, c)[str(con)]
        self.assertEqual(lv["Состояние"], "ослаблен")
        self.assertIn("изменилась", lv["Причины"][0])
        MD.living_scan(s)
        n = s.db.execute("SELECT text FROM notifications WHERE case_id=?", (c,)).fetchall()
        self.assertTrue(any("Офис в Котке" in r[0] for r in n))
        s.mark(c, "source", a, "discarded", "фейк")
        self.assertEqual(MD.living(s, c)[str(con)]["Состояние"], "под угрозой")

    def test_blind_review_and_guest_guard(self):
        import provenio_collab as CB
        import provenio_minds as MD
        s = new_store()
        c = s.add_case("Слепая")
        s.chain_add(c, "conclusion", "Аккаунты принадлежат одному человеку")
        s.chain_add(c, "conclusion", "Офис находится в Котке")
        MD.blind_add(s, c, "Анна", "аккаунты принадлежат одному человеку из Москвы")
        r = MD.blind_compare(s, c)
        self.assertEqual(r["Сравнение"][0]["Итог"], "совпал")
        self.assertEqual(r["Не нашли при слепой проверке"], ["Офис находится в Котке"])
        sess = {"case": c, "role": "blind", "guest": True}
        for path in ("weights", "dossier", "blind_compare", "discuss"):
            with self.assertRaises(CB.Denied):
                CB.check(s, path, {"case": [str(c)]}, {}, sess)
        self.assertEqual(CB.check(s, "chain", {"case": [str(c)]}, {}, sess), c)
        self.assertEqual(CB.check(s, "blind", {}, {"case": c, "text": "x"}, sess), c)
        a = s.chain_add(c, "source", "страница")
        r1 = s.chain_add(c, "reasoning", "значит, один автор", parent_id=a)
        n = s.chain_add(c, "note", "проверить почту", parent_id=r1)
        seen = CB.guest_filter("chain", s.chain(c), sess)
        self.assertFalse(any(x["kind"] in ("conclusion", "reasoning") for x in seen))
        self.assertEqual(next(x for x in seen if x["id"] == n)["parent_id"], a)
        self.assertEqual(len(CB.guest_filter("chain", s.chain(c), {"case": c, "role": "editor"})), len(s.chain(c)))

    def test_timezone_profile(self):
        import provenio_minds as MD
        s = new_store()
        c = s.add_case("Пояс")
        commits = [{"date": f"2025-03-{d:02d}T{h:02d}:15:00+03:00", "msg": "fix"} for d, h in ((1, 10), (2, 11), (3, 23))]
        utc = [f"2025-04-{1 + i % 28:02d}T{6 + i % 15:02d}:00:00Z" for i in range(40)]
        s.add_tool_result(c, "github_user", "ivan", {"Коммиты": commits, "События": utc})
        r = MD.timezone_profile(s, c)
        self.assertEqual(r["Явные смещения времени"][0]["Смещение"], "+03:00")
        self.assertTrue(r["По ритму активности"]["Вероятный пояс"].startswith("UTC"))
        self.assertIn("+03:00", r["Вывод"])

    def test_farm_detector(self):
        import provenio_minds as MD
        s = new_store()
        c = s.add_case("Ферма")
        sid, _ = s.add_tool_result(c, "x", "q", {"a": 1})
        s._link_entities(c, sid, [("account", f"twitter:news_vesti{i}") for i in (1, 2, 3)])
        for d, cr in (("a1.example", "2024-05-01"), ("a2.example", "2024-05-02"), ("a3.example", "2024-05-03")):
            s.add_tool_result(c, "whois", d, {"Создан": cr})
        for h in ("https://one.example/", "https://two.example/"):
            self._web(s, c, h, "<script>gtag('config','G-ABCDEF1234')</script>")
        s.db.commit()
        r = MD.farm(s, c)
        kinds = " ".join(g["Признак"] for g in r["Признаки"])
        self.assertIn("news_vesti", kinds)
        self.assertIn("трёх дней", kinds)
        self.assertIn("G-ABCDEF1234", kinds)
        self.assertGreaterEqual(r["Оценка «одна сеть», %"], 60)

    def test_blind_spots_and_track_record(self):
        import provenio_minds as MD
        s = new_store()
        c1, c2 = s.add_case("Один"), s.add_case("Два")
        a = self._web(s, c1, "https://www.shady.example/x", "<p>email boss@shady.example</p>")
        s._link_entities(c1, a, [("email", "boss@shady.example")])
        s.db.commit()
        b = self._web(s, c2, "https://shady.example/y", "<p>y</p>")
        s.mark(c2, "source", b, "discarded", "подделка")
        sp = MD.blind_spots(s, c1)
        whys = [x["Почему"] for x in sp["Список"]]
        self.assertIn("только один источник", whys)
        self.assertIn("нет скриншота страницы", whys)
        row = MD.suggest_reliability(s, "shady.example")
        self.assertEqual((row["Использован"], row["Отброшен"]), (2, 1))
        self.assertLessEqual(row["Предлагаемая надёжность"], row["Средняя оценка"])

    def test_ui_module_aliases_do_not_clash(self):
        import re
        src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "provenio_ui.py"), encoding="utf-8").read()
        aliases = re.findall(r"^import (\w+) as (\w+)", src, re.M)
        names = [a for _, a in aliases]
        self.assertEqual(len(names), len(set(names)), [n for n in names if names.count(n) > 1])


class PersonaTests(unittest.TestCase):
    """3.9 (партия 4): человек за аккаунтами."""

    def test_writing_style_and_layout_slips(self):
        import provenio_persona as PS
        r = PS.writing_style({"q": "ghbdtn , щас приду))) кто то звонил в 14.00..."})
        self.assertIn("ghbdtn → привет", r["Ошибки раскладки"])
        self.assertIn("«кто то» без дефиса", r["Привычки"])
        same = PS.compare_texts("Привет , как дела ? щас буду))) кто то звонил", "Привет , ты где ? щас приеду))) кто то писал")
        diff = PS.compare_texts("Привет , как дела ? щас буду))) кто то звонил", "Уважаемые коллеги. Сообщаю — встреча в 14:00. «Отчёт» готов.")
        self.assertGreater(same["Сходство почерка, %"], diff["Сходство почерка, %"])

    def test_self_facts_and_profile_meta(self):
        import provenio_persona as PS
        f = PS.self_facts("Мне 27, живу в Санкт-Петербург. Работаю в «Яндекс». he/him 🇷🇺 @ivan_dev")
        self.assertEqual(f["Возраст"][0]["Значение"], "27")
        self.assertEqual(f["Город"][0]["Значение"], "Санкт-Петербург")
        self.assertEqual(f["Работа"][0]["Значение"], "Яндекс")
        self.assertIn("@ivan_dev", f["Ники"][0]["Значение"])
        m = PS.profile_meta('<title>X</title><meta property="og:title" content="Ivan"><meta content="Bio" name="description">')
        self.assertEqual((m["Имя"], m["Описание"]), ("Ivan", "Bio"))

    def test_mail_pattern(self):
        import provenio_persona as PS
        pers, c = PS.infer_pattern(["info@acme.com", "ivan.petrov@acme.com", "olga.kuz@acme.com", "x@other.com"], "acme.com")
        self.assertEqual(pers, ["ivan.petrov", "olga.kuz"])
        self.assertEqual(c.most_common(1)[0][0], "имя.фамилия")
        self.assertIn("petr.sidorov", PS.apply_pattern("имя.фамилия", "Пётр", "Сидоров"))
        s = new_store()
        cid = s.add_case("Почта")
        sid, _ = s.add_tool_result(cid, "x", "q", {"a": 1})
        s._link_entities(cid, sid, [("email", "anna.lee@acme.com"), ("email", "bob.ray@acme.com")])
        s.db.commit()
        r = PS.mail_pattern_case(s, cid, "acme.com", "Иван Петров")
        self.assertIn("ivan.petrov@acme.com", r["Вероятный адрес"])

    def test_tg_id_age(self):
        import provenio_persona as PS
        self.assertTrue(PS.tg_id_age({"q": "123456789"})["Зарегистрирован примерно"].startswith("2015"))
        self.assertEqual(PS.tg_id_age({"q": "6100000000 | 6000000000=2023-01-01; 6200000000=2023-03-01"})["Зарегистрирован примерно"], "2023-01")
        self.assertIn("канала", PS.tg_id_age({"q": "-1001234567890"})["Итог"])

    def test_smtp_talk_with_fake_server(self):
        import socket
        import threading
        import provenio_persona as PS
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            c, _ = srv.accept()
            f = c.makefile("rb")
            nl = bytes([13, 10])
            c.sendall(b"220 test ESMTP" + nl)
            while True:
                ln = f.readline().decode().strip()
                if not ln:
                    break
                if ln.startswith("EHLO"):
                    c.sendall(b"250-test" + nl + b"250 OK" + nl)
                elif ln.startswith("RCPT") and "real@" in ln:
                    c.sendall(b"250 OK" + nl)
                elif ln.startswith("RCPT"):
                    c.sendall(b"550 no such user" + nl)
                elif ln.startswith("QUIT"):
                    c.sendall(b"221 bye" + nl)
                    break
                else:
                    c.sendall(b"250 OK" + nl)
            c.close()
        threading.Thread(target=serve, daemon=True).start()
        real, fake, log = PS._smtp_talk("127.0.0.1", "real@acme.com", "zzz@acme.com", timeout=5, port=port)
        srv.close()
        self.assertEqual((real, fake), (250, 550))
        self.assertTrue(any("RCPT TO:<real@acme.com>" in x for x in log))
        self.assertFalse(any("DATA" in x for x in log))          # письмо не отправляется

    def test_smtp_refuses_behind_proxy_and_vk_needs_key(self):
        import provenio_persona as PS
        import provenio_tools as TT
        old = dict(TT.SETTINGS)
        try:
            TT.SETTINGS["proxy"] = "socks5://127.0.0.1:9050"
            with self.assertRaises(ValueError):
                PS.smtp_check({"q": "a@example.com"})
            TT.SETTINGS["proxy"] = ""
            TT.SETTINGS["keys"] = {}
            with self.assertRaises(ValueError):
                PS.vk_profile({"q": "durov"})
        finally:
            TT.SETTINGS.clear()
            TT.SETTINGS.update(old)

    def test_same_person(self):
        import provenio_persona as PS
        s = new_store()
        c = s.add_case("Один?")
        a, _ = s.add_tool_result(c, "x", "a", {"t": 1})
        b, _ = s.add_tool_result(c, "x", "b", {"t": 2})
        s._link_entities(c, a, [("account", "github:ivanp"), ("email", "ivan@mail.example")])
        s._link_entities(c, b, [("account", "twitter:ivanp_"), ("email", "ivan@mail.example")])
        s.db.commit()
        r = PS.same_person(s, c, "github:ivanp", "twitter:ivanp_")
        self.assertGreaterEqual(r["Оценка «один человек», %"], 25)
        self.assertTrue(any("ivan@mail.example" in x for x in r["За"]))
        with self.assertRaises(ValueError):
            PS.same_person(s, c, "github:ivanp", "nobody")


class OrgsTests(unittest.TestCase):
    """3.9 (партия 5): организации и инфраструктура (сеть подменена)."""

    def test_internal_leaks_finds_and_masks(self):
        from unittest import mock
        import provenio_orgs as O
        page = ('<script src="/app.js"></script>')
        js = ('fetch("http://10.12.0.5:8080/api");var a="https://jira.corp.acme.local/x";'
              'var s="https://staging-api.acme.com/v1";var b="acme-files.s3.eu-west-1.amazonaws.com";'
              'var k="AKIA' + 'ABCDEFGHIJKLMNOP";\n//# sourceMappingURL=app.js.map')
        with mock.patch.object(O, "_html", side_effect=lambda u, **k: ("https://acme.com/", page) if u.endswith("acme.com") or u.endswith("acme.com/") else (u, js)):
            r = O.internal_leaks({"q": "https://acme.com"})
        kinds = r["Находки"]
        self.assertIn("10.12.0.5:8080", [x["Значение"] for x in kinds["частный IP"]])
        self.assertTrue(any("acme.local" in x["Значение"] for x in kinds["внутренний домен"]))
        self.assertTrue(any("staging-api.acme.com" in x["Значение"] for x in kinds["служебный хост"]))
        self.assertTrue(any("amazonaws" in x["Значение"] for x in kinds["облачное хранилище"]))
        self.assertIn("карта исходников", kinds)
        self.assertEqual(r["Похоже на ключи"][0]["Маска"], "AKIA…MNOP")
        self.assertNotIn("ABCDEFGHIJKLMNOP", json.dumps(r, ensure_ascii=False))

    def test_template_fingerprint(self):
        import provenio_orgs as O
        a = O._fingerprint('<div class="hdr x"><ul class="nav"><li><a>1</a></li><li><a>2</a></li></ul></div><p class="t">a</p>' * 3)
        b = O._fingerprint('<div class="hdr y"><ul class="nav"><li><a>9</a></li><li><a>8</a></li></ul></div><p class="t">b</p>' * 3)
        c = O._fingerprint('<table><tr><td>1</td></tr></table><form><input><button>x</button></form>' * 3)
        self.assertGreater(len(a & b) / len(a | b), 0.8)
        self.assertEqual(len(a & c), 0)

    def test_shell_network_flags(self):
        from unittest import mock
        import provenio_orgs as O
        comp = {"Название": "ООО Ромашка", "ИНН": "1", "Регистрация": "01.01.2015", "Прекращена": "", "Руководитель": "Генеральный директор: Иванов Иван Иванович", "Адрес": "г. Москва, ул. Ленина, д. 1, оф. 5"}
        others = [dict(comp, ИНН=str(i), Название=f"ООО Фирма {i}", Прекращена="01.01.2020" if i % 2 else "", Адрес="г. Москва, ул. Ленина, д. 1, оф. 9") for i in range(2, 9)]
        calls = iter([[comp], others])
        with mock.patch.object(O, "egrul", side_effect=lambda q, job=None: next(calls)), mock.patch.object(O.time, "sleep"):
            r = O.shell_network({"q": "1"})
        self.assertEqual(r["Руководитель"], "Иванов Иван Иванович")
        flags = " ".join(r["Признаки"])
        self.assertIn("массовый", flags)
        self.assertIn("одному адресу", flags)
        self.assertIn("уже закрыты", flags)

    def test_reverse_owner_groups_domains(self):
        from unittest import mock
        import provenio_orgs as O
        rows = [{"name_value": "a.acme.com\nwww.acme.com", "not_before": "2020-01-01T00", "issuer_name": "C=US, O=DigiCert Inc, CN=x"},
                {"name_value": "acme.org", "not_before": "2022-05-01T00", "issuer_name": "O=Sectigo Limited"}]
        with mock.patch.object(O.T, "_get_json", return_value=rows):
            r = O.reverse_owner({"q": "Acme Inc"})
        doms = {d["Домен"]: d for d in r["Домены"]}
        self.assertEqual(doms["acme.com"]["Сертификатов"], 2)
        self.assertEqual(doms["acme.org"]["Первый"], "2022-05-01")
        self.assertIn("организация", r["Искали"])

    def test_techs_and_gdoc_dorks_and_trademarks(self):
        import provenio_orgs as O
        self.assertEqual(set(O._techs("<p>Python, PostgreSQL и Kubernetes; знание 1С</p>")) >= {"python", "postgresql", "kubernetes", "1с"}, True)
        self.assertNotIn("go", O._techs("we go to the gym"))
        self.assertTrue(any("docs.google.com" in x for x in O.gdoc({"q": "acme.com"})["Поисковые запросы"]))
        self.assertIn("WIPO Global Brand Database (весь мир)", O.trademarks({"q": "Acme"})["Реестры"])
        with self.assertRaises(ValueError):
            O.gov_tenders({"q": "123"})
        with self.assertRaises(ValueError):
            O.cis_registry({"q": "kz:123"})


class DarkTests(unittest.TestCase):
    """3.9 (партия 6): USDT, пасты, Intelligence X, .onion (сеть подменена)."""

    def test_flows_and_tron(self):
        from unittest import mock
        import provenio_dark as D
        me = "T" + "A" * 33
        acc = {"data": [{"balance": 2_000_000, "create_time": 1600000000000, "trc20": [{D.USDT_TRON: "5000000"}]}]}
        tx = {"data": [{"block_timestamp": 1700000000000, "from": "TX1", "to": me, "value": "10000000", "token_info": {"decimals": 6}},
                       {"block_timestamp": 1700000500000, "from": me, "to": "TX2", "value": "4000000", "token_info": {"decimals": 6}},
                       {"block_timestamp": 1700000900000, "from": "TX1", "to": me, "value": "1000000", "token_info": {"decimals": 6}}],
              "meta": {}}
        with mock.patch.object(D.T, "_get_json", side_effect=lambda url, **k: acc if "transactions" not in url else tx), \
                mock.patch.object(D.time, "sleep"):
            r = D.usdt_trace({"q": me})
        self.assertEqual((r["Баланс USDT"], r["Баланс TRX"]), (5.0, 2.0))
        self.assertEqual((r["Получено"], r["Отправлено"]), (11.0, 4.0))
        top = r["Главные контрагенты"][0]
        self.assertEqual((top["Адрес"], top["Получено от"], top["Переводов"]), ("TX1", 11.0, 2))

    def test_ton_fragment_usernames(self):
        from unittest import mock
        import provenio_dark as D
        a = "UQ" + "A" * 46

        def fake(path):
            if path.startswith("accounts/") and path.count("/") == 1:
                return {"address": "0:" + "a" * 64, "balance": 3_000_000_000, "status": "active", "name": "Иван", "is_scam": False}
            if "backresolve" in path:
                return {"domains": ["ivan.ton"]}
            if D.TG_USERNAMES in path:
                return {"nft_items": [{"metadata": {"name": "@ivan_cool"}}]}
            if D.TG_NUMBERS in path:
                return {"nft_items": []}
            return {"events": []}
        with mock.patch.object(D, "_tonapi", side_effect=fake):
            r = D.usdt_trace({"q": a})
        self.assertEqual(r["Имя кошелька"], "Иван")
        self.assertEqual(r["Ники Telegram (Fragment)"], ["@ivan_cool"])
        self.assertEqual(r["Домены .ton"], ["ivan.ton"])
        self.assertNotIn("Анонимные номера Telegram (+888)", r)
        with self.assertRaises(ValueError):
            D.usdt_trace({"q": "0xabc"})

    def test_intelx_hides_leak_contents(self):
        from unittest import mock
        import provenio_dark as D
        calls = []

        def fake(path, body=None):
            calls.append(path)
            if path == "/intelligent/search":
                return {"id": "s1"}
            if path.startswith("/intelligent/search/result"):
                return {"status": 1, "records": [{"bucket": "leaks.public.general", "name": "big_dump.csv", "date": "2024-01-01", "storageid": "x", "media": 1},
                                                  {"bucket": "pastes", "bucketh": "Pastes", "name": "paste1", "date": "2024-02-02", "storageid": "y", "media": 1}]}
            if path.startswith("/file/preview"):
                return "user@acme.com mentioned here"
        with mock.patch.object(D, "_ix", side_effect=fake), mock.patch.object(D.time, "sleep"):
            r = D.intelx_search({"q": "acme.com"})
        leak, paste = r["Результаты"]
        self.assertIn("не показывается", leak["Содержимое"])
        self.assertNotIn("Отрывок", leak)
        self.assertIn("mentioned", paste["Отрывок"])
        self.assertFalse(any("sid=x" in c for c in calls))   # содержимое утечки даже не запрашивается

    def test_paste_and_onion_without_keys_or_tor(self):
        from unittest import mock
        import provenio_dark as D
        import provenio_web2 as WB
        old = dict(D.T.SETTINGS)
        try:
            D.T.SETTINGS["keys"] = {}
            r = D.paste_mentions({"q": "acme.com"})
            self.assertIn("site%3Apastebin.com", r["Поиск по сайтам паст"]["Google"])
            with self.assertRaises(ValueError):
                D.intelx_search({"q": "x"})
        finally:
            D.T.SETTINGS.clear()
            D.T.SETTINGS.update(old)
        onion = "a" * 56 + ".onion"
        idx = ("http://" + onion + "/<br>").encode()
        with mock.patch.object(D.T, "_get", return_value=(200, {}, "", idx)), mock.patch.object(WB, "_tor_proxy", return_value=None):
            r = D.onion_search({"q": "http://" + onion + "/page"})
        self.assertEqual(r["В индексе Ahmia"], "да")
        self.assertIn("Tor не найден", r["Через Tor"])


class FieldTests(unittest.TestCase):
    """3.9 (партия 7): транспорт, место, изображения (сеть подменена)."""

    def test_vessels_and_vin_and_plates(self):
        from unittest import mock
        import provenio_field as F
        self.assertEqual(F.craft({"q": "273123456"})["Флаг (по коду MID)"], "Россия")
        self.assertEqual(F.craft({"q": "IMO 9321483"})["Контрольная цифра"], "верна")
        self.assertIn("неверна", F.craft({"q": "IMO 9321484"})["Контрольная цифра"])
        with mock.patch.object(F.T, "_get_json", return_value={"Results": [{"Make": "HONDA", "Model": "Accord", "ModelYear": "2003"}]}):
            v = F.vin_plate({"q": "1HGCM82633A004352"})
        self.assertTrue(v["Контрольная цифра (9-й знак)"].startswith("верна"))
        self.assertEqual(v["Модельный год (по 10-му знаку)"], "2003")
        self.assertEqual(v["NHTSA vPIC"]["Марка"], "HONDA")
        self.assertEqual(F.vin_plate({"q": "A123BC777"})["Регион"], "Москва")          # латиница в номере тоже понимается
        self.assertEqual(F.vin_plate({"q": "о777ор 116"})["Регион"], "Татарстан")
        self.assertEqual(F.vin_plate({"q": "123ABC02"})["Регион"], "Алматы")
        self.assertEqual(F.vin_plate({"q": "1234 AB-7"})["Регион"], "Минск")
        self.assertEqual(F.vin_plate({"q": "AA1234BB"})["Регион"], "Киев")

    def test_flight_check_claim(self):
        from unittest import mock
        import provenio_field as F
        fr = {"response": {"flightroute": {"callsign_icao": "AFL1234", "airline": {"name": "Aeroflot"},
                                          "origin": {"municipality": "Moscow", "iata_code": "SVO", "country_name": "Russia"},
                                          "destination": {"municipality": "Ufa", "iata_code": "UFA", "country_name": "Russia"}}}}
        with mock.patch.object(F.T, "_get_json", return_value=fr):
            self.assertIn("нет", F.flight_check({"q": "SU1234 | Sochi"})["Сверка"])
            self.assertIn("есть", F.flight_check({"q": "SU1234 | Ufa"})["Сверка"])
        with self.assertRaises(ValueError):
            F.flight_check({"q": "привет"})

    def test_country_clues_and_sun(self):
        import datetime
        import provenio_field as F
        c = F.country_clues("Дүкен, бағасы 500 ₸, сайт shop.kz")["Кандидаты"]
        self.assertEqual(c[0]["Страна"], "Казахстан")
        self.assertEqual(F.country_clues("Ціна 200 ₴, вул. Шевченка, їжа")["Кандидаты"][0]["Страна"], "Украина")
        self.assertEqual(F.country_clues("ქართული")["Кандидаты"][0]["Страна"], "Грузия")
        el, az = F.sun_position(55.75, 37.62, datetime.datetime(2025, 6, 21, 9, 30, tzinfo=datetime.timezone.utc))
        self.assertAlmostEqual(el, 57.7, delta=1.0)          # полдень в Москве около летнего солнцестояния
        self.assertAlmostEqual(az, 180, delta=6)
        r = F.shadow_height({"q": "55.75, 37.62 | 2025-06-21 09:30 | 1"})
        self.assertAlmostEqual(r["Высота объекта, м"], 1.58, delta=0.08)
        self.assertEqual(F.shadow_height({"q": "тень A 120, тень B 300, высота A 1.8"})["Высота B, м"], 4.5)
        self.assertIn("горизонт", F.shadow_height({"q": "55.75, 37.62 | 2025-12-21 23:00 | 1"})["Итог"])

    def test_ocr_entities_and_case(self):
        from unittest import mock
        import provenio_field as F
        e = F.ocr_entities("Связь: Ivan@Example.com, +7 916 555-12-34, TeIegram @ivan_osint")
        self.assertIn(("email", "ivan@example.com"), e)
        self.assertIn(("phone", "+79165551234"), e)
        self.assertIn(("account", "telegram:ivan_osint"), e)
        s = new_store()
        c = s.add_case("OCR")
        sid, _ = s.add_tool_result(c, "x", "q", {"a": 1})
        fn = s.add_attachment(sid, "screenshot", b"PNG", "png")
        path = os.path.abspath(os.path.join(s.snap_dir, fn))
        with mock.patch.object(F, "ocr_files", return_value={path: "пишите boss@acme.com"}) as m:
            r = F.ocr_case(s, c)
            self.assertEqual((r["Распознано сейчас"], r["Новых сущностей"]), (1, 1))
            r2 = F.ocr_case(s, c)                                    # второй раз — без повторного распознавания
            self.assertEqual(r2["Распознано сейчас"], 0)
            self.assertEqual(m.call_count, 1)
        self.assertTrue(any(x["value"] == "boss@acme.com" for x in s.entities(c)))

    def test_keys_and_formats(self):
        import provenio_field as F
        old = dict(F.T.SETTINGS)
        try:
            F.T.SETTINGS["keys"] = {"wigle": "no-colon"}
            with self.assertRaises(ValueError):
                F.wigle({"q": "Home"})
        finally:
            F.T.SETTINGS.clear()
            F.T.SETTINGS.update(old)
        with self.assertRaises(ValueError):
            F.cadastre({"q": "77-01-1"})
        with self.assertRaises(ValueError):
            F.video_frames({"q": "C:/нет/такого/файла.mp4"})


class TgDiscordTests(unittest.TestCase):
    """3.9 (партия 8): Telegram, Discord, приём материалов (сеть подменена)."""

    PAGE = ('<div class="tgme_widget_message_wrap"><div data-post="chan/10"><a class="tgme_widget_message_forwarded_from_name" '
            'href="https://t.me/srcchan/5">Источник</a><div class="tgme_widget_message_text js-message_text">Реклама. ООО Ромашка ИНН 7707083893 '
            'erid: 2VtzqvABCDE подписывайтесь <a href="https://t.me/partner_ch">@partner_ch</a></div><time datetime="2026-01-02T10:00:00+00:00"></time></div>'
            '<div class="tgme_widget_message_wrap"><div data-post="chan/13"><div class="tgme_widget_message_text">обычный пост</div>'
            '<time datetime="2026-01-03T10:00:00+00:00"></time></div>')

    def test_snowflake_and_links(self):
        import provenio_tgdc as G
        self.assertEqual(G.snowflake("80351110224678912"), "2015-08-10 17:26:37 UTC")
        r = G.discord_links({"q": "https://cdn.discordapp.com/attachments/1012345678901234567/1112345678901234567/a.png?ex=6612a1b2&is=66115032&hm=x"})
        a = r["Разбор"][0]
        self.assertEqual(a["Файл"], "a.png")
        self.assertEqual(a["Ссылка действует до"], "2024-04-07 13:37:54 UTC")
        c = G.tg_link({"q": "https://t.me/c/1234567890/55"})
        self.assertEqual(c["ID чата"], "-1001234567890")
        self.assertEqual(G.tg_link({"q": "t.me/proxy?server=1.2.3.4&port=443"})["Сервер"], "1.2.3.4")

    def test_secrets_offline_makes_no_requests(self):
        from unittest import mock
        import provenio_tgdc as G
        tok = base64.urlsafe_b64encode(b"80351110224678912").decode().rstrip("=") + ".GxYzAb." + "x" * 38
        text = ("https://discord.com/api/webhooks/1234567890123456789/" + "A" * 68 + " " + tok + " 123456789:AA" + "b" * 33)
        with mock.patch.object(G.T, "_get", side_effect=AssertionError("сеть запрещена")), \
                mock.patch.object(G.T, "_get_json", side_effect=AssertionError("сеть запрещена")):
            r = G.secrets_offline({"q": text})
        self.assertEqual(r["Вебхуки Discord"][0]["ID вебхука"], "1234567890123456789")
        self.assertEqual(r["Токены Discord"][0]["ID владельца токена"], "80351110224678912")
        self.assertEqual(r["Токены ботов Telegram"][0]["ID бота Telegram"], "123456789")
        self.assertNotIn("A" * 20, json.dumps(r))                      # сами токены показаны только маской

    def test_ads_reposts_deleted_from_page(self):
        from unittest import mock
        import provenio_tgdc as G
        with mock.patch.object(G, "_tg_page", return_value=self.PAGE), mock.patch.object(G.time, "sleep"):
            ads = G.tg_ads({"q": "chan"})
            rep = G.tg_reposts({"q": "chan | 1"})
        self.assertEqual(ads["Каналы"]["chan"]["Рекламных"], 1)
        self.assertEqual(ads["Рекламодатели по ИНН"][0]["ИНН"], "7707083893")
        self.assertIn("partner_ch", [x[0] for x in ads["Рекламируемые каналы"]])
        self.assertEqual(rep["Главные источники репостов"][0]["Канал"], "srcchan")
        cdx = [["original", "timestamp"], ["https://t.me/chan/11", "20260101000000"]]
        arch = '<meta property="og:description" content="удалённый текст"><iframe src="?embed=1"></iframe>'
        with mock.patch.object(G, "_tg_page", return_value=self.PAGE), mock.patch.object(G.time, "sleep"), \
                mock.patch.object(G.T, "_get_json", return_value=cdx), \
                mock.patch.object(G.T, "_get", return_value=(200, {}, "", arch.encode())):
            d = G.tg_deleted({"q": "chan 1"})
        self.assertEqual(d["Пропущено номеров"], 2)                      # 11 и 12
        self.assertEqual(d["Пропуски с копиями в архиве"][0]["Текст из архива"], "удалённый текст")

    def test_intake_receipt_and_custody(self):
        import hashlib
        import provenio_tgdc as G
        s = new_store()
        c = s.add_case("Источник")
        r = G.intake(s, c, "Ворон", "analyst", "Signal", [("photo.jpg", b"JPEGDATA"), ("doc.pdf", b"%PDF-1.4")], "встреча")
        self.assertEqual(r["Файлов"], 2)
        self.assertEqual(r["Файлы"][0]["SHA-256"], hashlib.sha256(b"JPEGDATA").hexdigest())
        cu = s.custody(c)
        self.assertEqual((cu[0]["from_who"], cu[0]["method"], cu[0]["digest"]), ("источник «Ворон»", "Signal", r["Сводный отпечаток"]))
        kinds = [a["kind"] for a in s.attachments(c)[r["Источник в кейсе"]]]
        self.assertEqual(kinds.count("material"), 2)
        self.assertIn("receipt", kinds)
        with self.assertRaises(ValueError):
            G.intake(s, c, "", "a", "m", [("x", b"1")])

    def test_keys_required_and_id_traces_local(self):
        import provenio_tgdc as G
        old = dict(G.T.SETTINGS)
        try:
            G.T.SETTINGS["keys"] = {}
            with self.assertRaises(ValueError):
                G.tg_bot_card({"q": "@durov"})
            with self.assertRaises(ValueError):
                G.discord_user({"q": "80351110224678912"})
            s = new_store()
            c = s.add_case("ID")
            s.add_tool_result(c, "x", "q", {"note": "user 80351110224678912 banned"})
            r = G.id_traces({"q": "80351110224678912"}, s)
            self.assertEqual(r["Если это Discord ID"]["Создан"], "2015-08-10 17:26:37 UTC")
            self.assertTrue(r["В ваших кейсах"] and r["В ваших кейсах"] != "не встречался")
        finally:
            G.T.SETTINGS.clear()
            G.T.SETTINGS.update(old)


class PatchUpdateTests(unittest.TestCase):
    """3.9.1: лёгкие обновления без нового exe."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix="pv_upd_")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _rt(self, build="3.9.0", deps=None):
        import provenio_launch as L
        return {"build": build, "deps": deps or L.DEPS, "launcher": str(L.LAUNCHER), "overlay": "", "note": "",
                "python": "%d.%d" % sys.version_info[:2], "frozen": True, "patchable": True}

    def _zip(self, version="3.9.5", files=None, extra=None, manifest_patch=None):
        import io, zipfile
        import provenio_launch as L
        files = files or {"provenio_demo_mod.py": b"VALUE = 42\n", "assets/i18n/xx.json": b"{}"}
        m = {"version": version, "launcher": L.LAUNCHER, "python": "%d.%d" % sys.version_info[:2], "deps": L.DEPS,
             "imports": ["json"], "files": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}
        m.update(manifest_patch or {})
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("manifest.json", json.dumps(m))
            for k, v in {**files, **(extra or {})}.items():
                z.writestr(k, v)
        return buf.getvalue()

    def test_versions_and_deps_are_pinned(self):
        import provenio as P
        import provenio_launch as L
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertEqual(L.BUILD, P.APP_VERSION, "BUILD в provenio_launch.py должен совпадать с APP_VERSION")
        self.assertEqual(L.DEPS, L.deps_fingerprint(os.path.join(root, "requirements-build.txt")),
                         "requirements-build.txt изменился: обновите DEPS (лёгкие обновления на старые exe не встанут)")

    def test_make_patch_manifest(self):
        import zipfile
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
        import make_patch as MP
        path, m = MP.build(self.tmp)
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            for rel, sha in m["files"].items():
                self.assertEqual(hashlib.sha256(z.read(rel)).hexdigest(), sha)
        self.assertIn("provenio_ui.py", names)
        self.assertIn("assets/i18n/en.json", names)
        self.assertNotIn("provenio_launch.py", names)
        self.assertNotIn("provenio", m["imports"])
        self.assertIn("json", m["imports"])

    def test_install_check_tamper_and_rollback(self):
        import provenio_launch as L
        import provenio_update as PU
        rt = self._rt()
        m = PU.install(self._zip("3.9.5"), self.tmp, rt)
        root = PU.app_root(self.tmp)
        d = os.path.join(root, "3.9.5")
        self.assertEqual(L.read_state(root)["version"], "3.9.5")
        self.assertEqual(L.check_overlay(d, build="3.9.0")[1], None)
        self.assertEqual(L.check_overlay(d, build="3.9.5")[1], "не новее exe")
        PU.install(self._zip("3.9.6"), self.tmp, rt)
        st = L.read_state(root)
        self.assertEqual((st["version"], st["previous"]), ("3.9.6", "3.9.5"))
        with open(os.path.join(root, "3.9.6", "provenio_demo_mod.py"), "ab") as f:
            f.write(b"# tampered")
        self.assertIn("файл изменён", L.check_overlay(os.path.join(root, "3.9.6"), build="3.9.0")[1])
        self.assertEqual(m["version"], "3.9.5")

    def test_install_rejects_bad_archives(self):
        import provenio_update as PU
        rt = self._rt()
        with self.assertRaises(ValueError):          # другие библиотеки — только полное обновление
            PU.install(self._zip(manifest_patch={"deps": "0000000000000000"}), self.tmp, rt)
        with self.assertRaises(ValueError):          # лишний файл в архиве
            PU.install(self._zip(extra={"evil.py": b"x"}), self.tmp, rt)
        bad = self._zip(files={"../escape.py": b"x"})
        with self.assertRaises(ValueError):          # выход за пределы папки
            PU.install(bad, self.tmp, rt)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escape.py")))
        with self.assertRaises(ValueError):          # подменённый файл при той же записи в манифесте
            z = self._zip()
            PU.install(z.replace(b"VALUE = 42", b"VALUE = 43"), self.tmp, rt)
        with self.assertRaises(ValueError):          # старый exe без лёгких обновлений
            PU.install(self._zip(), self.tmp, dict(rt, patchable=False))
        self.assertEqual(PU.read_manifest(self._zip())["version"], "3.9.5")

    def test_overlay_finder_and_failed_overlay_falls_back(self):
        import importlib
        import provenio_launch as L
        d = os.path.join(self.tmp, "ovl")
        os.makedirs(d)
        with open(os.path.join(d, "provenio_ovl_probe.py"), "w") as f:
            f.write("WHERE = 'overlay'\n")
        fnd = L.OverlayFinder(d)
        sys.meta_path.insert(0, fnd)
        try:
            self.assertEqual(importlib.import_module("provenio_ovl_probe").WHERE, "overlay")
        finally:
            sys.meta_path.remove(fnd)
            sys.modules.pop("provenio_ovl_probe", None)
        # патч, который падает при загрузке, помечается нерабочим и программа берёт код из exe
        root = os.path.join(self.tmp, "app")
        v = "99.0.0"
        vd = os.path.join(root, v)
        os.makedirs(vd)
        files = {"provenio_ovl_ui.py": b"raise RuntimeError('boom')\n"}
        for k, b in files.items():
            open(os.path.join(vd, k), "wb").write(b)
        json.dump({"version": v, "launcher": L.LAUNCHER, "python": "%d.%d" % sys.version_info[:2], "deps": L.DEPS, "imports": [],
                   "files": {k: hashlib.sha256(b).hexdigest() for k, b in files.items()}}, open(os.path.join(vd, "manifest.json"), "w"))
        L.write_state(root, {"version": v})
        builtin = os.path.join(self.tmp, "builtin")
        os.makedirs(builtin)
        open(os.path.join(builtin, "provenio_ovl_ui.py"), "w").write("WHERE = 'exe'\n")
        sys.path.insert(0, builtin)
        try:
            mod = L.load(root, True, ui="provenio_ovl_ui")
            self.assertEqual(mod.WHERE, "exe")
            st = L.read_state(root)
            self.assertTrue(st["bad"])
            self.assertIn("boom", st["error"])
            self.assertEqual(L.choose_overlay(root)[2], "патч помечен как нерабочий")
        finally:
            sys.path.remove(builtin)
            sys.modules.pop("provenio_ovl_ui", None)

    def test_rollback_to_previous_or_exe(self):
        import provenio_launch as L
        import provenio_update as PU
        root = PU.app_root(self.tmp)
        L.write_state(root, {"version": "3.9.6", "previous": "3.9.5"})
        self.assertEqual(PU.rollback(self.tmp)["to"], PU.runtime()["build"] or "версия exe")   # предыдущего патча на диске нет
        self.assertEqual(L.read_state(root), {})


if __name__ == "__main__":
    unittest.main()
