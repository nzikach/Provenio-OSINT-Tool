"""3.5: языки, анонимность и гигиена аналитика.

- транслитерация имён между алфавитами (кириллица, казахский, украинский, грузинский, армянский, греческий,
  иврит, арабский, корейский, японская кана, китайские фамилии) и обратно в кириллицу;
- определение языка текста;
- перевод через настроенный сервис (DeepL, LibreTranslate или локальная модель Ollama);
- проверка анонимности: IP через прокси и напрямую, Tor, утечки DNS, User-Agent, что идёт мимо прокси;
- легенды (sock puppets): учёт без паролей и журнал, в каком кейсе какая легенда использовалась.
"""
import json
import os
import re
import subprocess
import unicodedata
import urllib.parse
import urllib.request
import uuid
from collections import Counter

import provenio as P
import provenio_tools as T

# ================================================================= транслитерация
RU = dict(zip("абвгдезийклмнопрстуфы", "abvgdeziiklmnoprstufy"))
RU_SYSTEMS = {
    "Загранпаспорт РФ (ICAO 9303)": {**RU, "ё": "e", "ж": "zh", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
                                      "ъ": "ie", "ь": "", "э": "e", "ю": "iu", "я": "ia"},
    "BGN/PCGN (англоязычные СМИ)": {**RU, "й": "y", "ё": "yo", "ж": "zh", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh",
                                     "щ": "shch", "ъ": "", "ь": "", "э": "e", "ю": "yu", "я": "ya"},
    "Немецкая традиция": {**RU, "в": "w", "з": "s", "й": "j", "ё": "jo", "ж": "sch", "х": "ch", "ц": "z", "ч": "tsch",
                          "ш": "sch", "щ": "schtsch", "ъ": "", "ь": "", "э": "e", "ю": "ju", "я": "ja", "с": "ss"},
    "Французская традиция": {**RU, "у": "ou", "й": "ï", "ё": "io", "ж": "j", "х": "kh", "ц": "ts", "ч": "tch", "ш": "ch",
                             "щ": "chtch", "ъ": "", "ь": "", "э": "e", "ю": "iou", "я": "ia"},
    "Польская традиция": {**RU, "в": "w", "й": "j", "ё": "io", "ж": "ż", "х": "ch", "ц": "c", "ч": "cz", "ш": "sz",
                          "щ": "szcz", "ъ": "", "ь": "", "э": "e", "ю": "ju", "я": "ja"},
}
UK = {**dict(zip("абвдезклмнопрстуф", "abvdezklmnoprstuf")), "г": "h", "ґ": "g", "е": "e", "є": "ie", "ж": "zh", "и": "y",
      "і": "i", "ї": "i", "й": "i", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch", "ь": "", "ю": "iu", "я": "ia", "'": ""}
UK_START = {"є": "ye", "ї": "yi", "й": "y", "ю": "yu", "я": "ya"}
KK = {**dict(zip("абвгдезиклмнопрстуфы", "abvgdeziklmnoprstufy")), "ә": "ä", "ғ": "ğ", "ё": "io", "ж": "j", "й": "i",
      "қ": "q", "ң": "ñ", "ө": "ö", "ұ": "ū", "ү": "ü", "х": "h", "һ": "h", "ц": "ts", "ч": "ch", "ш": "ş", "щ": "şş",
      "ъ": "", "і": "ı", "ь": "", "э": "e", "ю": "iu", "я": "ia"}
KA = dict(zip("აბგდევზთიკლმნოპჟრსტუფქღყშჩცძწჭხჯჰ",
              ["a", "b", "g", "d", "e", "v", "z", "t", "i", "k'", "l", "m", "n", "o", "p'", "zh", "r", "s", "t'", "u",
               "p", "k", "gh", "q'", "sh", "ch", "ts", "dz", "ts'", "ch'", "kh", "j", "h"]))
HY = dict(zip("աբգդեզէըթժիլխծկհձղճմյնշոչպջռսվտրցւփքօֆ",
              ["a", "b", "g", "d", "e", "z", "e", "y", "t", "zh", "i", "l", "kh", "ts", "k", "h", "dz", "gh", "ch", "m",
               "y", "n", "sh", "o", "ch", "p", "j", "r", "s", "v", "t", "r", "ts", "v", "p", "k", "o", "f"]))
EL = dict(zip("αβγδεζηθικλμνξοπρσςτυφχψω",
              ["a", "v", "g", "d", "e", "z", "i", "th", "i", "k", "l", "m", "n", "x", "o", "p", "r", "s", "s", "t", "y",
               "f", "ch", "ps", "o"]))
EL_DI = {"ου": "ou", "αι": "ai", "ει": "ei", "οι": "oi", "μπ": "mp", "ντ": "nt", "γγ": "ng", "γκ": "gk", "αυ": "av", "ευ": "ev"}
HE = {"א": "", "ב": "v", "ג": "g", "ד": "d", "ה": "h", "ו": "v", "ז": "z", "ח": "kh", "ט": "t", "י": "y", "כ": "kh", "ך": "kh",
      "ל": "l", "מ": "m", "ם": "m", "נ": "n", "ן": "n", "ס": "s", "ע": "", "פ": "f", "ף": "f", "צ": "ts", "ץ": "ts", "ק": "k",
      "ר": "r", "ש": "sh", "ת": "t"}
AR = {"ا": "a", "أ": "a", "إ": "i", "آ": "aa", "ب": "b", "ت": "t", "ث": "th", "ج": "j", "ح": "h", "خ": "kh", "د": "d",
      "ذ": "dh", "ر": "r", "ز": "z", "س": "s", "ش": "sh", "ص": "s", "ض": "d", "ط": "t", "ظ": "z", "ع": "'", "غ": "gh",
      "ف": "f", "ق": "q", "ك": "k", "ل": "l", "م": "m", "ن": "n", "ه": "h", "و": "w", "ي": "y", "ى": "a", "ة": "a",
      "ء": "'", "ؤ": "'", "ئ": "'", "پ": "p", "چ": "ch", "ژ": "zh", "گ": "g", "ک": "k", "ی": "y"}
AR_NAMES = {"محمد": ["Muhammad", "Mohammed", "Mohamed", "Mohammad", "Muhammed"], "أحمد": ["Ahmed", "Ahmad"],
            "علي": ["Ali"], "حسن": ["Hassan", "Hasan"], "حسين": ["Hussein", "Hussain", "Husayn"],
            "عبدالله": ["Abdullah", "Abdallah", "Abd Allah"], "عبد الله": ["Abdullah", "Abdallah"],
            "يوسف": ["Yousef", "Yusuf", "Youssef"], "إبراهيم": ["Ibrahim", "Ebrahim"], "عمر": ["Omar", "Umar"],
            "خالد": ["Khaled", "Khalid"], "مصطفى": ["Mustafa", "Moustafa", "Mostafa"], "محمود": ["Mahmoud", "Mahmud"],
            "فاطمة": ["Fatima", "Fatma", "Fatemeh"], "عائشة": ["Aisha", "Aysha", "Aicha"], "مريم": ["Maryam", "Mariam"],
            "سعيد": ["Saeed", "Said", "Saied"], "كريم": ["Karim", "Kareem"], "جمال": ["Jamal", "Gamal"],
            "ناصر": ["Nasser", "Nasir"], "رضا": ["Reza", "Rida", "Ridha"], "حمزة": ["Hamza", "Hamzah"]}
ZH = dict(zip("王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严武戴莫孔向汤",
              "Wang Li Zhang Liu Chen Yang Huang Zhao Wu Zhou Xu Sun Ma Zhu Hu Guo He Gao Lin Luo Zheng Liang Xie Song Tang Xu "
              "Han Feng Deng Cao Peng Zeng Xiao Tian Dong Yuan Pan Yu Jiang Cai Yu Du Ye Cheng Su Wei Lü Ding Ren Shen Yao Lu "
              "Jiang Cui Zhong Tan Lu Wang Fan Jin Shi Liao Jia Xia Wei Fu Fang Bai Zou Meng Xiong Qin Qiu Jiang Yin Xue Yan "
              "Duan Lei Hou Long Shi Tao Li He Gu Mao Hao Gong Shao Wan Qian Yan Wu Dai Mo Kong Xiang Tang".split()))
ZH.update(zip("伟芳娜敏静丽强磊军洋勇艳杰娟涛明超秀霞平刚桂英华文玉兰红建国志海梅鹏斌宇浩凯晶婷雪琳欣慧佳俊鑫博东小云峰辉成新春光天子晓宏亮飞波阳健生德永立振中庆一安清嘉思雨晨涵怡萱轩泽睿豪然诗梓若瑞家美淑珍凤琴素",
              "Wei Fang Na Min Jing Li Qiang Lei Jun Yang Yong Yan Jie Juan Tao Ming Chao Xiu Xia Ping Gang Gui Ying Hua Wen Yu "
              "Lan Hong Jian Guo Zhi Hai Mei Peng Bin Yu Hao Kai Jing Ting Xue Lin Xin Hui Jia Jun Xin Bo Dong Xiao Yun Feng Hui "
              "Cheng Xin Chun Guang Tian Zi Xiao Hong Liang Fei Bo Yang Jian Sheng De Yong Li Zhen Zhong Qing Yi An Qing Jia Si Yu "
              "Chen Han Yi Xuan Xuan Ze Rui Hao Ran Shi Zi Ruo Rui Jia Mei Shu Zhen Feng Qin Su".split()))
ZH_ALT = {"Zhang": ["Chang", "Cheung"], "Li": ["Lee", "Lei"], "Chen": ["Chan", "Tan"], "Huang": ["Wong", "Hwang"],
          "Zhou": ["Chou", "Chow"], "Xu": ["Hsu", "Hui"], "Liu": ["Lau", "Lew"], "Zhao": ["Chao", "Chiu"], "Wu": ["Ng", "Woo"],
          "Lin": ["Lam", "Lim"], "Zheng": ["Cheng", "Cheang"], "Guo": ["Kuo", "Kwok"], "Yang": ["Yeung", "Young"]}
KO_I = ["g", "kk", "n", "d", "tt", "r", "m", "b", "pp", "s", "ss", "", "j", "jj", "ch", "k", "t", "p", "h"]
KO_V = ["a", "ae", "ya", "yae", "eo", "e", "yeo", "ye", "o", "wa", "wae", "oe", "yo", "u", "wo", "we", "wi", "yu", "eu", "ui", "i"]
KO_F = ["", "k", "k", "k", "n", "n", "n", "t", "l", "k", "m", "l", "l", "l", "p", "l", "m", "p", "p", "t", "t", "ng", "t", "t", "k", "t", "p", "t"]
KO_SURN = {"김": ["Kim", "Gim"], "이": ["Lee", "Yi", "Rhee"], "박": ["Park", "Pak", "Bak"], "최": ["Choi", "Choe"],
           "정": ["Jung", "Jeong", "Chung"], "강": ["Kang", "Gang"], "조": ["Cho", "Jo"], "윤": ["Yoon", "Yun"],
           "장": ["Jang", "Chang"], "임": ["Lim", "Im", "Rim"], "한": ["Han"], "오": ["Oh", "O"], "서": ["Seo", "Suh"],
           "신": ["Shin", "Sin"], "권": ["Kwon", "Gwon"], "황": ["Hwang"], "안": ["Ahn", "An"], "송": ["Song"],
           "류": ["Ryu", "Yoo", "Yu"], "홍": ["Hong"]}
_KANA = ("あa いi うu えe おo かka きki くku けke こko さsa しshi すsu せse そso たta ちchi つtsu てte とto なna にni ぬnu ねne のno "
         "はha ひhi ふfu へhe ほho まma みmi むmu めme もmo やya ゆyu よyo らra りri るru れre ろro わwa をo んn がga ぎgi ぐgu げge "
         "ごgo ざza じji ずzu ぜze ぞzo だda ぢji づzu でde どdo ばba びbi ぶbu べbe ぼbo ぱpa ぴpi ぷpu ぺpe ぽpo "
         "きゃkya きゅkyu きょkyo しゃsha しゅshu しょsho ちゃcha ちゅchu ちょcho にゃnya にゅnyu にょnyo ひゃhya ひゅhyu ひょhyo "
         "みゃmya みゅmyu みょmyo りゃrya りゅryu りょryo ぎゃgya ぎゅgyu ぎょgyo じゃja じゅju じょjo びゃbya びゅbyu びょbyo ぴゃpya ぴゅpyu ぴょpyo")
JA = {}
for item in _KANA.split():
    k, v = re.match(r"([^\x00-\x7f]+)(.*)", item).groups()
    JA[k] = v
    JA["".join(chr(ord(c) + 0x60) for c in k)] = v   # катакана
LAT2CYR = [("shch", "щ"), ("sch", "щ"), ("zh", "ж"), ("kh", "х"), ("ts", "ц"), ("tz", "ц"), ("ch", "ч"), ("sh", "ш"),
           ("yu", "ю"), ("iu", "ю"), ("ya", "я"), ("ia", "я"), ("yo", "ё"), ("ye", "е"),
           ("ph", "ф"), ("th", "т"), ("w", "в"), ("x", "кс"), ("q", "к"), ("c", "к"), ("j", "дж"), ("h", "х"), ("y", "й")] + \
    list(zip("abvgdezijklmnoprstuf", "абвгдезийклмнопрстуф"))


def _apply(text, table, multi=None, start=None):
    out, low, i, prev = [], text.lower(), 0, " "
    while i < len(low):
        if multi:
            two = low[i:i + 2]
            if two in multi:
                out.append(multi[two])
                i, prev = i + 2, two[-1]
                continue
        ch = low[i]
        if start and ch in start and not prev.isalpha():
            out.append(start[ch])
        else:
            out.append(table.get(ch, ch))
        prev, i = ch, i + 1
    s = "".join(out)
    return " ".join(w[:1].upper() + w[1:] for w in s.split(" "))


def _hangul(text):
    out = []
    for ch in text:
        c = ord(ch) - 0xAC00
        if 0 <= c < 11172:
            out.append(KO_I[c // 588] + KO_V[(c % 588) // 28] + KO_F[c % 28])
        else:
            out.append(ch)
    return " ".join(w[:1].upper() + w[1:] for w in "".join(out).split(" "))


def _kana(text):
    out, i = [], 0
    while i < len(text):
        two, one = text[i:i + 2], text[i]
        if two in JA:
            out.append(JA[two]); i += 2; continue
        if one in "っッ" and i + 1 < len(text):
            nxt = JA.get(text[i + 1:i + 3]) or JA.get(text[i + 1], "")
            out.append(nxt[:1]); i += 1; continue
        if one == "ー" and out:
            out.append(out[-1][-1:]); i += 1; continue
        out.append(JA.get(one, one)); i += 1
    return "".join(out).capitalize()


def scripts(text):
    c = Counter()
    for ch in text:
        if not ch.isalpha():
            continue
        n = unicodedata.name(ch, "")
        c["Кириллица" if "CYRILLIC" in n else "Латиница" if "LATIN" in n else "Арабское" if "ARABIC" in n else
          "Иврит" if "HEBREW" in n else "Грузинское" if "GEORGIAN" in n else "Армянское" if "ARMENIAN" in n else
          "Греческое" if "GREEK" in n else "Хангыль" if "HANGUL" in n else
          "Кана" if ("HIRAGANA" in n or "KATAKANA" in n) else "Иероглифы" if "CJK" in n else
          "Деванагари" if "DEVANAGARI" in n else "Тайское" if "THAI" in n else "другое"] += 1
    return c


def translit_world(p):
    """Имя на любом алфавите → латинские написания по разным системам (как его ищут в паспортах, СМИ, соцсетях)
    и обратно в кириллицу. Для поиска одного человека в разных странах и базах."""
    q = " ".join(p.get("q", "").split())
    if not q:
        raise ValueError("Введите имя")
    sc = scripts(q)
    main = sc.most_common(1)[0][0] if sc else "Латиница"
    out = {"Ввод": q, "Алфавит": main, "Варианты": {}}
    v = out["Варианты"]
    if main == "Кириллица":
        low = q.lower()
        if re.search(r"[әғқңөұүһ]", low):
            v["Казахский (латиница 2021)"] = _apply(q, KK)
        if re.search(r"[ієїґ]", low):
            v["Украинский (паспорт, 2010)"] = _apply(q, UK, start=UK_START)
        for name, tab in RU_SYSTEMS.items():
            v[name] = _apply(q, {**tab, "і": "i", "ї": "yi", "є": "ye", "ґ": "g", "ә": "a", "ғ": "g", "қ": "k",
                                 "ң": "n", "ө": "o", "ұ": "u", "ү": "u", "һ": "h", "ў": "u"})
        # «е» в начале слова и после гласной часто пишут как «ye»
        v["Распространённый вариант с «ye»"] = re.sub(r"(?<![^\W\d_])E|(?<=[aeiouy])e", lambda m: "Ye" if m.group(0) == "E" else "ye",
                                                     v["BGN/PCGN (англоязычные СМИ)"])
    elif main == "Грузинское":
        v["Национальная система (2002)"] = _apply(q, KA)
        v["Без апострофов (соцсети)"] = _apply(q, KA).replace("'", "")
    elif main == "Армянское":
        low = q.lower().replace("ու", "u").replace("և", "ev")
        v["Распространённая (паспорт)"] = _apply(re.sub(r"(?<!\w)ե", "ye", re.sub(r"(?<!\w)ո", "vo", low)), HY)
        v["Без замены начальных ե/ո"] = _apply(low, HY)
    elif main == "Греческое":
        plain = "".join(c for c in unicodedata.normalize("NFD", q) if unicodedata.category(c) != "Mn")
        v["ELOT 743 (паспорт)"] = _apply(plain, EL, EL_DI)
        v["Упрощённый (соцсети)"] = _apply(plain, EL, {**EL_DI, "μπ": "b", "ντ": "d", "γκ": "g"})
    elif main == "Иврит":
        v["Согласные (гласные в иврите не пишутся — проверьте с носителем)"] = _apply(q, HE)
        v["Вариант с b/p/k вместо v/f/kh"] = _apply(q, {**HE, "ב": "b", "פ": "p", "כ": "k"})
    elif main == "Арабское":
        known = [AR_NAMES[w] for w in re.findall(r"\S+", q) if w in AR_NAMES]
        if q in AR_NAMES:
            known = [AR_NAMES[q]]
        if known:
            v["Известные написания"] = [" ".join(x) for x in _product(known)][:12]
        base = re.sub(r"(?<!\S)ال", "al-", q)
        v["Побуквенно (согласные)"] = _apply(base, AR)
        v["С приставкой el-"] = v["Побуквенно (согласные)"].replace("Al-", "El-").replace("al-", "el-")
    elif main == "Хангыль":
        name = q.strip()
        if " " not in name and 2 <= len(name) <= 4:     # корейское имя пишут слитно: фамилия — первый слог
            name = name[0] + " " + name[1:]
        v["Новая романизация (2000)"] = _hangul(name)
        first = q.strip()[:1]
        if first in KO_SURN and " " in name:
            given = _hangul(name.split(" ", 1)[1])
            v["Как обычно пишут"] = [f"{sn} {given}" for sn in KO_SURN[first]] + [f"{given} {KO_SURN[first][0]}"]
    elif main == "Кана":
        v["Хэпбёрн"] = _kana(q)
    elif main == "Иероглифы":
        py = [ZH.get(c) for c in q if not c.isspace()]
        if all(py):
            v["Пиньинь (фамилия + имя)"] = py[0] + " " + "".join(x.lower() for x in py[1:]).capitalize() if len(py) > 1 else py[0]
            if py[0] in ZH_ALT:
                v["Фамилия в Гонконге, Тайване, Сингапуре"] = ZH_ALT[py[0]]
        else:
            v["Пиньинь"] = "иероглифы не все в словаре фамилий и частых имён — используйте ссылку ниже"
            if py and py[0]:
                v["Фамилия"] = [py[0]] + ZH_ALT.get(py[0], [])
        v["Онлайн-конвертер"] = "https://www.chineseconverter.com/en/convert/chinese-to-pinyin"
    else:
        low = q.lower()
        for a, b in LAT2CYR:
            low = low.replace(a, b)
        v["В кириллицу (приблизительно)"] = " ".join(w[:1].upper() + w[1:] for w in low.split(" "))
    flat = []
    for x in v.values():
        for y in (x if isinstance(x, list) else [x]):
            if isinstance(y, str) and not y.startswith("http") and y not in flat and len(y) < 80 and " — " not in y:
                flat.append(y)
    out["Для поиска (все варианты)"] = flat
    out["Подсказка"] = "Ищите каждое написание в кавычках; в соцсетях люди часто пишут имя «как слышат», без системы."
    return out


def _product(lists):
    res = [[]]
    for lst in lists:
        res = [r + [x] for r in res for x in lst][:50]
    return res


# ================================================================= язык текста
STOP = {
    "ru": "и в не на что с как это по но он она они я мы вы был быть его для",
    "uk": "і в не на що з як це та але він вона вони я ми ви був бути його для",
    "be": "і ў не на што з як гэта па але ён яна яны я мы вы быў",
    "bg": "и в не на че се да като това по но той тя те аз ние вие беше",
    "sr": "и у не на да се је као што то по али он она они ја ми ви",
    "kk": "және мен бұл бір деп үшін да де бар жоқ емес осы ол олар біз сіз",
    "en": "the and of to in is it that for on with as was at by be this have",
    "de": "der die und in den von zu das mit sich des auf für ist im dem nicht ein eine",
    "fr": "le la les de des et en un une du est que qui dans pour pas sur au avec",
    "es": "el la de que y en los del se las por un una para con no es al lo",
    "it": "il di che e la in un per non una sono del della è le con si da",
    "pt": "o a de que e do da em um para é com não uma os no se na por",
    "pl": "i w nie na że się z do to jest jak co ale o po tak jego",
    "tr": "ve bir bu da de için ile ne çok daha gibi olan var mı ama",
    "nl": "de het een en van in is dat op te zijn met voor niet",
    "cs": "a v se na je že to s z do jsem jako ale o pro",
    "uz": "va bu bir uchun bilan ham emas edi bor yoʻq men biz",
    "az": "və bir bu da də üçün ilə ki çox olan var amma",
    "id": "yang dan di ini itu dengan untuk dari tidak ada ke akan",
}
LANG_NAMES = {"ru": "русский", "uk": "украинский", "be": "белорусский", "bg": "болгарский", "sr": "сербский", "kk": "казахский",
              "en": "английский", "de": "немецкий", "fr": "французский", "es": "испанский", "it": "итальянский",
              "pt": "португальский", "pl": "польский", "tr": "турецкий", "nl": "нидерландский", "cs": "чешский",
              "uz": "узбекский", "az": "азербайджанский", "id": "индонезийский", "ar": "арабский", "fa": "персидский",
              "ur": "урду", "he": "иврит", "ka": "грузинский", "hy": "армянский", "el": "греческий", "ko": "корейский",
              "ja": "японский", "zh": "китайский", "hi": "хинди", "th": "тайский", "mn": "монгольский"}


def detect_lang(text):
    sc = scripts(text)
    if not sc:
        return []
    main = sc.most_common(1)[0][0]
    low = text.lower()
    words = re.findall(r"[^\W\d_]+", low)
    fixed = {"Иврит": "he", "Грузинское": "ka", "Армянское": "hy", "Греческое": "el", "Хангыль": "ko", "Деванагари": "hi",
             "Тайское": "th"}
    if main in fixed:
        return [(fixed[main], 0.97, f"алфавит: {main.lower()}")]
    if main == "Кана" or (main == "Иероглифы" and sc.get("Кана")):
        return [("ja", 0.95, "есть кана")]
    if main == "Иероглифы":
        return [("zh", 0.9, "иероглифы без каны")]
    if main == "Арабское":
        if re.search(r"[ٹڈڑںے]", text):
            return [("ur", 0.9, "буквы урду ٹ ڈ ڑ ں ے")]
        if re.search(r"[پچژگ]", text) or text.count("ی") > text.count("ي"):
            return [("fa", 0.88, "персидские буквы پ چ ژ گ ی")]
        return [("ar", 0.9, "арабский алфавит без персидских букв")]
    cand = [k for k in STOP if (k in ("ru", "uk", "be", "bg", "sr", "kk")) == (main == "Кириллица")]
    scores = {}
    for k in cand:
        sw = set(STOP[k].split())
        scores[k] = sum(1 for w in words if w in sw) / max(1, len(words))
    marks = {"uk": r"[іїєґ]", "be": r"[ў]", "kk": r"[әғқңөұүһ]", "sr": r"[јљњђћџ]", "ru": r"[ыэъё]",
             "pl": r"[ąęłńśźż]", "tr": r"[ğış]", "de": r"[äöüß]", "fr": r"[éèêàçœ]", "es": r"[ñ¿¡]", "pt": r"[ãõ]",
             "cs": r"[řůě]", "az": r"[əğı]", "uz": r"(?:oʻ|gʻ|o'|g')"}
    for k, rx in marks.items():
        if k in scores and re.search(rx, low):
            scores[k] += 0.08
    if main == "Кириллица" and not re.search(r"[әғқңөұүһ]", low) and re.search(r"[өү]", low):
        scores["mn"] = 0.2
    tot = sum(scores.values()) or 1
    return [(k, round(v / tot, 2), "служебные слова и особые буквы") for k, v in sorted(scores.items(), key=lambda x: -x[1])[:3] if v > 0]


def lang_detect(p):
    """Определяет язык текста по алфавиту, особым буквам и служебным словам (без интернета)."""
    t = p.get("q", "")
    if len(t.strip()) < 3:
        raise ValueError("Вставьте текст")
    res = detect_lang(t)
    sc = scripts(t)
    return {"Язык": LANG_NAMES.get(res[0][0], res[0][0]) if res else "не определён",
            "Варианты": [{"Язык": LANG_NAMES.get(k, k), "Код": k, "Уверенность": v, "Почему": why} for k, v, why in res],
            "Алфавиты": dict(sc), "Подсказка": "На коротких фразах (меньше 5–6 слов) определение ненадёжно."}


# ================================================================= перевод
def translate(p):
    """Перевод через ваш сервис: DeepL (ключ), LibreTranslate (адрес и ключ) или локальная модель Ollama.
    Без настроенного сервиса — ссылки на онлайн-переводчики (текст уйдёт им в адресе)."""
    q = p.get("q", "").strip()
    m = re.match(r"^(ru|en|uk|kk|de|fr|es|ar|zh|tr|fa)\s*:\s*", q)
    target = m.group(1) if m else "ru"
    text = q[m.end():] if m else q
    if not text:
        raise ValueError("Вставьте текст. Чтобы переводить не на русский, начните с «en:», «de:» и т. п.")
    src = (detect_lang(text) or [("auto", 0, "")])[0][0]
    st = P.load_settings()
    keys = st.get("keys") or {}
    out = {"С языка": LANG_NAMES.get(src, src), "На язык": LANG_NAMES.get(target, target)}
    if keys.get("deepl"):
        k = keys["deepl"]
        host = "api-free.deepl.com" if k.endswith(":fx") else "api.deepl.com"
        req = urllib.request.Request(f"https://{host}/v2/translate", method="POST",
                                     data=json.dumps({"text": [text[:30000]], "target_lang": target.upper()}).encode(),
                                     headers={"Authorization": f"DeepL-Auth-Key {k}", "Content-Type": "application/json",
                                              "User-Agent": T.UA})
        with T._open(req, 60) as r:
            j = json.loads(r.read())
        out.update({"Перевод": j["translations"][0]["text"], "Сервис": "DeepL"})
        return out
    if st.get("translate_url"):
        body = {"q": text[:30000], "source": "auto", "target": target, "format": "text"}
        if keys.get("libretranslate"):
            body["api_key"] = keys["libretranslate"]
        url = st["translate_url"].rstrip("/")
        url = url if url.endswith("/translate") else url + "/translate"
        req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": T.UA})
        with T._open(req, 90) as r:
            j = json.loads(r.read())
        out.update({"Перевод": j.get("translatedText", ""), "Сервис": "LibreTranslate " + urllib.parse.urlparse(url).hostname})
        return out
    if st.get("ollama_url"):
        import provenio_ai_local as AL
        r = AL.generate(f"Переведи текст на {LANG_NAMES.get(target, target)} язык. Выведи только перевод.\n\n{text[:12000]}",
                        purpose="Перевод")
        out.update({"Перевод": r["text"], "Сервис": "Ollama " + r["model"],
                    "Внимание": "Перевод сделала языковая модель — сверяйте имена, числа и даты с оригиналом."})
        return out
    enc = urllib.parse.quote(text[:1500])
    out.update({"Перевод": "сервис перевода не настроен",
                "Как настроить": "Настройки → ключ DeepL, адрес LibreTranslate или локальная модель Ollama",
                "Google Переводчик": f"https://translate.google.com/?sl=auto&tl={target}&text={enc}&op=translate",
                "Яндекс Переводчик": f"https://translate.yandex.ru/?source_lang={src}&target_lang={target}&text={enc}",
                "Внимание": "По этим ссылкам текст уйдёт Google или Яндексу — не открывайте их для конфиденциальных материалов."})
    return out


# ================================================================= проверка анонимности
def _ip_via(handlers, timeout=20):
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), *handlers)
    with op.open(urllib.request.Request("https://check.torproject.org/api/ip", headers={"User-Agent": T.BROWSER_UA}),
                 timeout=timeout) as r:
        return json.loads(r.read(4096))


def _dns_servers():
    if os.name != "nt":
        try:
            return re.findall(r"^nameserver\s+(\S+)", open("/etc/resolv.conf", encoding="utf-8").read(), re.M)
        except OSError:
            return []
    try:
        out = subprocess.run(["ipconfig", "/all"], capture_output=True, timeout=15, creationflags=0x08000000).stdout
        text = out.decode("cp866", "replace")
    except Exception:
        return []
    res, grab = [], False
    for line in text.splitlines():
        if re.search(r"DNS[- ]?(Servers|серверы)", line, re.I):
            grab = True
            m = re.search(r":\s*([0-9a-fA-F:.%]+)\s*$", line)
            if m:
                res.append(m.group(1))
            continue
        if grab:
            m = re.match(r"^\s+([0-9a-fA-F:.%]+)\s*$", line)
            if m:
                res.append(m.group(1))
            else:
                grab = False
    return list(dict.fromkeys(res))


def opsec_check(p=None):
    """Насколько вы заметны при сборе: адрес через прокси и напрямую, Tor, утечки DNS, User-Agent,
    какие инструменты идут мимо прокси."""
    st = P.load_settings()
    proxy = (st.get("proxy") or "").strip()
    res, warn = {}, []
    try:
        d = _ip_via([])
        res["Ваш IP напрямую"] = d.get("IP")
    except Exception as e:
        res["Ваш IP напрямую"] = f"не удалось узнать ({type(e).__name__})"
        d = {}
    if proxy:
        try:
            v = _ip_via(T.proxy_handlers(proxy))
            res["IP, который видят сайты"] = v.get("IP")
            res["Это Tor"] = "да" if v.get("IsTor") else "нет"
            if v.get("IP") and v.get("IP") == d.get("IP"):
                warn.append("Прокси не скрывает адрес: сайты видят ваш настоящий IP")
        except Exception as e:
            res["IP, который видят сайты"] = f"прокси не отвечает ({type(e).__name__}: {str(e)[:60]})"
            warn.append("Прокси настроен, но не работает — запросы будут падать с ошибкой")
        if proxy.lower().startswith("socks5://"):
            warn.append("socks5:// разрешает имена сайтов на вашем компьютере — провайдер видит, куда вы ходите. "
                        "Используйте socks5h://")
    else:
        res["IP, который видят сайты"] = res["Ваш IP напрямую"]
        warn.append("Прокси не настроен: каждый сайт, который вы открываете через Provenio, видит ваш IP")
    res["Режим сети"] = ("Tor" if res.get("Это Tor") == "да" else "SOCKS5" if T.is_socks(proxy) else
                         "HTTP-прокси" if proxy else "напрямую")
    res["DNS-серверы системы"] = _dns_servers() or "не удалось определить"
    ua_stealth = bool(st.get("stealth_ua"))
    res["User-Agent при архивации"] = "как обычный браузер" if ua_stealth else "«Provenio … OSINT-research»"
    if not ua_stealth:
        warn.append("Provenio представляется сайтам как средство OSINT — владелец сайта увидит это в журнале. "
                    "Включите «Представляться обычным браузером» в настройках")
    res["Мимо прокси всегда идут"] = ("DNS-запросы, WHOIS (порт 43), проверка портов, TLS-сертификаты и почтовые серверы — "
                                      "у них нет поддержки прокси")
    res["Скриншоты"] = "через тот же прокси" if proxy else "напрямую"
    res["Предупреждения"] = warn or ["серьёзных утечек не найдено"]
    res["Итог"] = "есть риски" if warn else "в порядке"
    return res


# ================================================================= легенды (sock puppets)
PUPPET_FIELDS = ("name", "platform", "handle", "email", "phone", "persona", "status", "notes")
_PW = re.compile(r"(парол\w*|password|passwd|pwd|pass|пасс\w*)\s*[:=]", re.I)


def puppets(store):
    return store.kv_get(0, "puppets", []) or []


def puppet_save(store, data):
    item = {k: str(data.get(k) or "").strip()[:1500] for k in PUPPET_FIELDS}
    if not item["name"] or not item["platform"]:
        raise ValueError("Укажите имя легенды и платформу")
    if any(_PW.search(v) for v in item.values()):
        raise ValueError("Похоже на пароль. Пароли легенд храните в менеджере паролей, не в Provenio")
    lst = puppets(store)
    pid = str(data.get("id") or "")
    old = next((x for x in lst if x["id"] == pid), None)
    if old:
        old.update(item)
    else:
        item.update(id=uuid.uuid4().hex[:10], created=P.now_iso(), used=[])
        lst.append(item)
    store.kv_set(0, "puppets", lst)
    store.audit("puppet_saved", f"{item['name']} / {item['platform']}")
    return lst


def puppet_delete(store, pid):
    lst = [x for x in puppets(store) if x["id"] != pid]
    store.kv_set(0, "puppets", lst)
    store.audit("puppet_deleted", pid)
    return lst


def puppet_use(store, pid, case_id, what=""):
    lst = puppets(store)
    x = next((x for x in lst if x["id"] == pid), None)
    if not x:
        raise ValueError("Легенда не найдена")
    case = store.case(case_id)
    x.setdefault("used", []).append({"ts": P.now_iso(), "case": case_id, "case_name": case["name"] if case else "",
                                     "what": str(what)[:300]})
    x["used"] = x["used"][-200:]
    store.kv_set(0, "puppets", lst)
    store.audit("puppet_used", f"case={case_id} {x['name']} / {x['platform']}: {what}")
    return lst


TOOLS = {"translit_world": translit_world, "lang_detect": lang_detect, "translate": translate,
         "opsec_check": opsec_check}
T.TOOLS.update(TOOLS)
