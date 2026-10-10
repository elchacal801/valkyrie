"""Hand-compiled reference tables (compiled 2026-10-09 from general knowledge; incomplete; verify before relying on
any single entry). See the package docstring."""

from valkyrie_ir.knowledge import platforms as _platforms

COMPILED = "2026-10-09"

# Consumer mailbox and ISP domains: domain -> (provider, kind, country or "" when international)
# kind: "consumer" (free or paid personal mailbox service) or "isp" (mailbox bundled with internet access)
_CONSUMER = {
    "Google": ("consumer", "", ["gmail.com", "googlemail.com"]),
    "Microsoft": ("consumer", "", ["outlook.com", "hotmail.com", "live.com", "msn.com", "passport.com",
                                   "hotmail.co.uk", "hotmail.fr", "hotmail.de", "hotmail.it", "hotmail.es",
                                   "hotmail.nl", "hotmail.be", "hotmail.ca", "hotmail.com.br", "hotmail.com.ar",
                                   "hotmail.com.mx", "hotmail.co.jp", "hotmail.se", "hotmail.no", "hotmail.dk",
                                   "outlook.fr", "outlook.de", "outlook.it", "outlook.es", "outlook.co.uk",
                                   "outlook.com.br", "outlook.jp", "outlook.in", "live.co.uk", "live.fr", "live.de",
                                   "live.it", "live.nl", "live.be", "live.ca", "live.com.au", "live.com.mx",
                                   "live.se", "live.no", "live.dk", "windowslive.com"]),
    "Yahoo": ("consumer", "", ["yahoo.com", "ymail.com", "rocketmail.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de",
                               "yahoo.it", "yahoo.es", "yahoo.ca", "yahoo.com.au", "yahoo.com.br", "yahoo.com.mx",
                               "yahoo.com.ar", "yahoo.co.in", "yahoo.in", "yahoo.co.id", "yahoo.com.sg",
                               "yahoo.com.ph", "yahoo.com.vn", "yahoo.com.tw", "yahoo.com.hk", "yahoo.gr",
                               "yahoo.ie", "yahoo.se", "yahoo.dk", "yahoo.no", "yahoo.co.nz", "yahoo.co.za"]),
    "Yahoo Japan": ("consumer", "JP", ["yahoo.co.jp", "ybb.ne.jp"]),
    "Apple": ("consumer", "", ["icloud.com", "me.com", "mac.com"]),
    "AOL": ("consumer", "", ["aol.com", "aim.com", "aol.co.uk", "aol.fr", "aol.de"]),
    "Proton": ("consumer", "", ["protonmail.com", "proton.me", "pm.me", "protonmail.ch"]),
    "Tuta": ("consumer", "", ["tutanota.com", "tutanota.de", "tuta.io", "tuta.com", "tutamail.com", "keemail.me"]),
    "Zoho": ("consumer", "", ["zoho.com", "zohomail.com", "zohomail.eu"]),
    "Fastmail": ("consumer", "", ["fastmail.com", "fastmail.fm"]),
    "GMX / mail.com": ("consumer", "", ["gmx.com", "gmx.net", "mail.com", "email.com", "usa.com", "post.com",
                                        "consultant.com", "engineer.com", "myself.com"]),
    "GMX": ("consumer", "DE", ["gmx.de", "gmx.at", "gmx.ch"]),
    "WEB.DE": ("consumer", "DE", ["web.de"]),
    "Freenet": ("consumer", "DE", ["freenet.de"]),
    "T-Online": ("isp", "DE", ["t-online.de", "magenta.de"]),
    "Arcor / Vodafone DE": ("isp", "DE", ["arcor.de", "vodafone.de"]),
    "Posteo": ("consumer", "DE", ["posteo.de", "posteo.net"]),
    "Mailbox.org": ("consumer", "DE", ["mailbox.org"]),
    "Orange": ("isp", "FR", ["orange.fr", "wanadoo.fr"]),
    "Free": ("isp", "FR", ["free.fr", "aliceadsl.fr"]),
    "SFR": ("isp", "FR", ["sfr.fr", "neuf.fr", "cegetel.net", "club-internet.fr"]),
    "La Poste": ("consumer", "FR", ["laposte.net"]),
    "Bouygues": ("isp", "FR", ["bbox.fr"]),
    "Libero / Italiaonline": ("consumer", "IT", ["libero.it", "virgilio.it", "inwind.it", "iol.it", "blu.it"]),
    "TIM": ("isp", "IT", ["tim.it", "alice.it", "tin.it"]),
    "Tiscali": ("isp", "IT", ["tiscali.it"]),
    "Telefonica Spain": ("isp", "ES", ["telefonica.net", "movistar.es"]),
    "Terra": ("consumer", "BR", ["terra.com.br"]),
    "UOL / BOL": ("consumer", "BR", ["uol.com.br", "bol.com.br"]),
    "iG": ("consumer", "BR", ["ig.com.br"]),
    "Mail.ru": ("consumer", "RU", ["mail.ru", "inbox.ru", "list.ru", "bk.ru", "internet.ru"]),
    "Yandex": ("consumer", "RU", ["yandex.ru", "yandex.com", "ya.ru", "yandex.ua", "yandex.by", "yandex.kz"]),
    "Rambler": ("consumer", "RU", ["rambler.ru", "lenta.ru", "ro.ru"]),
    "Ukr.net": ("consumer", "UA", ["ukr.net", "i.ua", "meta.ua"]),
    "Tencent": ("consumer", "CN", ["qq.com", "foxmail.com", "vip.qq.com"]),
    "NetEase": ("consumer", "CN", ["163.com", "126.com", "yeah.net", "vip.163.com", "vip.126.com", "188.com"]),
    "Sina": ("consumer", "CN", ["sina.com", "sina.cn", "vip.sina.com"]),
    "Sohu": ("consumer", "CN", ["sohu.com"]),
    "Aliyun": ("consumer", "CN", ["aliyun.com"]),
    "China Mobile": ("isp", "CN", ["139.com"]),
    "Naver": ("consumer", "KR", ["naver.com"]),
    "Kakao / Daum": ("consumer", "KR", ["daum.net", "hanmail.net", "kakao.com"]),
    "NTT Docomo": ("isp", "JP", ["docomo.ne.jp"]),
    "au (KDDI)": ("isp", "JP", ["ezweb.ne.jp", "au.com"]),
    "SoftBank": ("isp", "JP", ["softbank.ne.jp", "i.softbank.jp"]),
    "Rediffmail": ("consumer", "IN", ["rediffmail.com"]),
    "Seznam": ("consumer", "CZ", ["seznam.cz", "email.cz", "post.cz"]),
    "Wirtualna Polska": ("consumer", "PL", ["wp.pl", "o2.pl", "tlen.pl"]),
    "Onet / Interia": ("consumer", "PL", ["onet.pl", "op.pl", "poczta.onet.pl", "interia.pl", "interia.eu"]),
    "Abv": ("consumer", "BG", ["abv.bg"]),
    "Bluewin (Swisscom)": ("isp", "CH", ["bluewin.ch"]),
    "Telenet": ("isp", "BE", ["telenet.be"]),
    "Proximus / Skynet": ("isp", "BE", ["skynet.be", "proximus.be"]),
    "Ziggo": ("isp", "NL", ["ziggo.nl", "home.nl", "upcmail.nl", "chello.nl"]),
    "KPN": ("isp", "NL", ["kpnmail.nl", "planet.nl", "hetnet.nl"]),
    "Telia": ("isp", "SE", ["telia.com"]),
    "Online.no": ("isp", "NO", ["online.no"]),
    "BT": ("isp", "GB", ["btinternet.com", "btopenworld.com", "talk21.com"]),
    "Sky": ("isp", "GB", ["sky.com"]),
    "Virgin Media": ("isp", "GB", ["virginmedia.com", "ntlworld.com", "blueyonder.co.uk"]),
    "TalkTalk": ("isp", "GB", ["talktalk.net", "tiscali.co.uk"]),
    "Comcast (Xfinity)": ("isp", "US", ["comcast.net"]),
    "Verizon": ("isp", "US", ["verizon.net"]),
    "AT&T": ("isp", "US", ["att.net", "sbcglobal.net", "bellsouth.net", "pacbell.net", "swbell.net",
                           "ameritech.net", "flash.net", "prodigy.net", "snet.net", "wans.net"]),
    "Cox": ("isp", "US", ["cox.net"]),
    "Charter (Spectrum)": ("isp", "US", ["charter.net", "twc.com", "rr.com", "roadrunner.com", "brighthouse.com"]),
    "Optimum": ("isp", "US", ["optonline.net", "optimum.net"]),
    "Frontier": ("isp", "US", ["frontier.com", "frontiernet.net"]),
    "EarthLink": ("isp", "US", ["earthlink.net", "mindspring.com"]),
    "CenturyLink": ("isp", "US", ["centurylink.net", "centurytel.net", "q.com", "qwest.net", "embarqmail.com"]),
    "Juno / NetZero": ("isp", "US", ["juno.com", "netzero.net", "netzero.com"]),
    "Rogers": ("isp", "CA", ["rogers.com"]),
    "Bell Canada": ("isp", "CA", ["sympatico.ca", "bell.net"]),
    "Shaw": ("isp", "CA", ["shaw.ca"]),
    "Telus": ("isp", "CA", ["telus.net"]),
    "Videotron": ("isp", "CA", ["videotron.ca"]),
    "Telstra BigPond": ("isp", "AU", ["bigpond.com", "bigpond.net.au", "telstra.com"]),
    "Optus": ("isp", "AU", ["optusnet.com.au"]),
    "iiNet": ("isp", "AU", ["iinet.net.au"]),
    "Spark (Xtra)": ("isp", "NZ", ["xtra.co.nz"]),
}

CONSUMER_DOMAINS = {d: (provider, kind, country) for provider, (kind, country, domains) in _CONSUMER.items()
                    for d in domains}

# ccTLD -> country or territory (ISO 3166-1 alpha-2 codes; .uk is the United Kingdom's ccTLD)
COUNTRY_BY_CCTLD = {
    "ac": "Ascension Island", "ad": "Andorra", "ae": "United Arab Emirates", "af": "Afghanistan",
    "ag": "Antigua and Barbuda", "ai": "Anguilla", "al": "Albania", "am": "Armenia", "ao": "Angola",
    "aq": "Antarctica", "ar": "Argentina", "as": "American Samoa", "at": "Austria", "au": "Australia",
    "aw": "Aruba", "ax": "Åland Islands", "az": "Azerbaijan", "ba": "Bosnia and Herzegovina", "bb": "Barbados",
    "bd": "Bangladesh", "be": "Belgium", "bf": "Burkina Faso", "bg": "Bulgaria", "bh": "Bahrain", "bi": "Burundi",
    "bj": "Benin", "bm": "Bermuda", "bn": "Brunei", "bo": "Bolivia", "br": "Brazil", "bs": "Bahamas",
    "bt": "Bhutan", "bw": "Botswana", "by": "Belarus", "bz": "Belize", "ca": "Canada", "cc": "Cocos (Keeling) Islands",
    "cd": "DR Congo", "cf": "Central African Republic", "cg": "Republic of the Congo", "ch": "Switzerland",
    "ci": "Côte d'Ivoire", "ck": "Cook Islands", "cl": "Chile", "cm": "Cameroon", "cn": "China", "co": "Colombia",
    "cr": "Costa Rica", "cu": "Cuba", "cv": "Cabo Verde", "cw": "Curaçao", "cx": "Christmas Island",
    "cy": "Cyprus", "cz": "Czechia", "de": "Germany", "dj": "Djibouti", "dk": "Denmark", "dm": "Dominica",
    "do": "Dominican Republic", "dz": "Algeria", "ec": "Ecuador", "ee": "Estonia", "eg": "Egypt", "er": "Eritrea",
    "es": "Spain", "et": "Ethiopia", "eu": "European Union", "fi": "Finland", "fj": "Fiji",
    "fk": "Falkland Islands", "fm": "Micronesia", "fo": "Faroe Islands", "fr": "France", "ga": "Gabon",
    "gd": "Grenada", "ge": "Georgia", "gf": "French Guiana", "gg": "Guernsey", "gh": "Ghana", "gi": "Gibraltar",
    "gl": "Greenland", "gm": "Gambia", "gn": "Guinea", "gp": "Guadeloupe", "gq": "Equatorial Guinea",
    "gr": "Greece", "gt": "Guatemala", "gu": "Guam", "gw": "Guinea-Bissau", "gy": "Guyana", "hk": "Hong Kong",
    "hn": "Honduras", "hr": "Croatia", "ht": "Haiti", "hu": "Hungary", "id": "Indonesia", "ie": "Ireland",
    "il": "Israel", "im": "Isle of Man", "in": "India", "io": "British Indian Ocean Territory", "iq": "Iraq",
    "ir": "Iran", "is": "Iceland", "it": "Italy", "je": "Jersey", "jm": "Jamaica", "jo": "Jordan", "jp": "Japan",
    "ke": "Kenya", "kg": "Kyrgyzstan", "kh": "Cambodia", "ki": "Kiribati", "km": "Comoros",
    "kn": "Saint Kitts and Nevis", "kp": "North Korea", "kr": "South Korea", "kw": "Kuwait",
    "ky": "Cayman Islands", "kz": "Kazakhstan", "la": "Laos", "lb": "Lebanon", "lc": "Saint Lucia",
    "li": "Liechtenstein", "lk": "Sri Lanka", "lr": "Liberia", "ls": "Lesotho", "lt": "Lithuania",
    "lu": "Luxembourg", "lv": "Latvia", "ly": "Libya", "ma": "Morocco", "mc": "Monaco", "md": "Moldova",
    "me": "Montenegro", "mg": "Madagascar", "mh": "Marshall Islands", "mk": "North Macedonia", "ml": "Mali",
    "mm": "Myanmar", "mn": "Mongolia", "mo": "Macao", "mp": "Northern Mariana Islands", "mq": "Martinique",
    "mr": "Mauritania", "ms": "Montserrat", "mt": "Malta", "mu": "Mauritius", "mv": "Maldives", "mw": "Malawi",
    "mx": "Mexico", "my": "Malaysia", "mz": "Mozambique", "na": "Namibia", "nc": "New Caledonia", "ne": "Niger",
    "nf": "Norfolk Island", "ng": "Nigeria", "ni": "Nicaragua", "nl": "Netherlands", "no": "Norway",
    "np": "Nepal", "nr": "Nauru", "nu": "Niue", "nz": "New Zealand", "om": "Oman", "pa": "Panama", "pe": "Peru",
    "pf": "French Polynesia", "pg": "Papua New Guinea", "ph": "Philippines", "pk": "Pakistan", "pl": "Poland",
    "pm": "Saint Pierre and Miquelon", "pn": "Pitcairn Islands", "pr": "Puerto Rico", "ps": "Palestine",
    "pt": "Portugal", "pw": "Palau", "py": "Paraguay", "qa": "Qatar", "re": "Réunion", "ro": "Romania",
    "rs": "Serbia", "ru": "Russia", "rw": "Rwanda", "sa": "Saudi Arabia", "sb": "Solomon Islands",
    "sc": "Seychelles", "sd": "Sudan", "se": "Sweden", "sg": "Singapore", "sh": "Saint Helena", "si": "Slovenia",
    "sk": "Slovakia", "sl": "Sierra Leone", "sm": "San Marino", "sn": "Senegal", "so": "Somalia",
    "sr": "Suriname", "ss": "South Sudan", "st": "São Tomé and Príncipe", "su": "Soviet Union (legacy ccTLD)",
    "sv": "El Salvador", "sx": "Sint Maarten", "sy": "Syria", "sz": "Eswatini", "tc": "Turks and Caicos Islands",
    "td": "Chad", "tf": "French Southern Territories", "tg": "Togo", "th": "Thailand", "tj": "Tajikistan",
    "tk": "Tokelau", "tl": "Timor-Leste", "tm": "Turkmenistan", "tn": "Tunisia", "to": "Tonga", "tr": "Türkiye",
    "tt": "Trinidad and Tobago", "tv": "Tuvalu", "tw": "Taiwan", "tz": "Tanzania", "ua": "Ukraine",
    "ug": "Uganda", "uk": "United Kingdom", "us": "United States", "uy": "Uruguay", "uz": "Uzbekistan",
    "va": "Vatican City", "vc": "Saint Vincent and the Grenadines", "ve": "Venezuela",
    "vg": "British Virgin Islands", "vi": "US Virgin Islands", "vn": "Vietnam", "vu": "Vanuatu",
    "wf": "Wallis and Futuna", "ws": "Samoa", "ye": "Yemen", "yt": "Mayotte", "za": "South Africa",
    "zm": "Zambia", "zw": "Zimbabwe",
}

# ccTLDs widely sold for generic use; a country inferred from them is weak.
GENERIC_USE_CCTLDS = {"ac", "ai", "am", "cc", "co", "fm", "gg", "io", "la", "ly", "me", "nu", "sh", "so", "to",
                      "tv", "vc", "ws", "sx"}

# Internationalised (non-ASCII) country-code TLDs -> country. Each is also matched in its xn-- (IDNA) form, which is
# computed from the Unicode form when the table is loaded, not typed by hand.
IDN_CCTLDS = {
    "рф": "Russia", "укр": "Ukraine", "бел": "Belarus", "срб": "Serbia", "мкд": "North Macedonia",
    "қаз": "Kazakhstan", "мон": "Mongolia", "бг": "Bulgaria", "ею": "European Union", "ευ": "European Union",
    "ελ": "Greece", "中国": "China", "中國": "China", "香港": "Hong Kong", "台湾": "Taiwan", "台灣": "Taiwan",
    "新加坡": "Singapore", "澳門": "Macao", "한국": "South Korea", "ไทย": "Thailand", "भारत": "India",
    "مصر": "Egypt", "امارات": "United Arab Emirates", "السعودية": "Saudi Arabia", "ایران": "Iran", "قطر": "Qatar",
    "الاردن": "Jordan", "المغرب": "Morocco", "الجزائر": "Algeria", "تونس": "Tunisia", "عمان": "Oman",
    "فلسطين": "Palestine", "გე": "Georgia", "հայ": "Armenia", "ලංකා": "Sri Lanka", "இலங்கை": "Sri Lanka",
    "சிங்கப்பூர்": "Singapore", "پاکستان": "Pakistan", "بھارت": "India", "سورية": "Syria", "عراق": "Iraq",
    "سودان": "Sudan",
}


def _idna(label: str) -> str | None:
    try:
        return label.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None


IDN_CCTLD_ASCII = {a: c for u, c in IDN_CCTLDS.items() if (a := _idna(u))}

# Public suffixes below a TLD, used to find the registrable (organisation) domain without the Public Suffix List.
# ccTLD -> second-level labels under which organisations register (co.uk, com.br, k12.tr ...). A ccTLD that is not
# listed uses _GENERIC_SLDS; an empty entry means registrations happen directly under the TLD. Heuristic and
# incomplete: a label missing here folds an organisation into the suffix above it, and an extra one splits it.
_SLDS = {
    "uk": "co ac gov ltd plc me net org sch nhs police mod nic",
    "au": "com net org edu gov asn id csiro",
    "nz": "co ac govt net org school geek gen kiwi iwi maori mil health cri parliament",
    "za": "co ac gov org net edu law mil nom school web",
    "in": "co firm net org gen ind ac edu res gov mil nic",
    "jp": "ac ad co ed go gr lg ne or",
    "kr": "co ac go or ne re pe hs ms es sc kg mil seoul busan daegu incheon gwangju daejeon ulsan gyeonggi gangwon "
          "chungbuk chungnam jeonbuk jeonnam gyeongbuk gyeongnam jeju",
    "br": "adm adv agr am arq art ato bio blog bmd cim cng cnt com coop def ecn eco edu emp eng esp etc eti far flog "
          "fm fnd fot fst g12 ggf gov imb ind inf jor jus leg lel mat med mil mp mus net nom not ntr odo org ppg pro "
          "psc psi qsl rec slg srv tmp trd tur tv vet vlog wiki zlg",
    "cn": "com net org gov edu ac mil ah bj cq fj gd gs gz gx ha hb he hi hl hn jl js jx ln nm nx qh sc sd sh sn sx "
          "tj xj xz yn zj",
    "tw": "com net org gov edu mil idv game ebiz club",
    "hk": "com net org gov edu idv",
    "sg": "com net org gov edu per",
    "my": "com net org gov edu mil name biz",
    "id": "co ac go or net web sch mil biz my",
    "th": "co ac go or net in mi",
    "ph": "com net org gov edu mil ngo",
    "vn": "com net org gov edu ac biz info int name pro health",
    "pk": "com net org gov edu fam biz web gob gok gon gop gos",
    "tr": "com gen net org biz info av dr bel pol gov k12 edu kep tsk mil web bbs tel name",
    "il": "co ac gov org net muni k12 idf",
    "mx": "com net org gob edu",
    "ar": "com edu gob gov int mil net org tur",
    "co": "com net org gov edu mil nom",
    "pe": "com net org gob edu mil nom",
    "ve": "com net org gob edu mil co info web",
    "ec": "com net org gob edu fin med pro info",
    "uy": "com net org gub edu mil",
    "es": "com nom org gob edu",
    "fr": "gouv asso com nom prd presse tm",
    "it": "gov edu",
    "at": "co or gv ac",
    "pl": "com net org gov edu info biz",
    "ua": "com net org gov edu in lg",
    "gr": "com net org gov edu",
    "pt": "com org gov edu",
    "eg": "com net org gov edu eun sci mil",
    "sa": "com net org gov edu med pub sch",
    "ae": "co net org gov ac sch mil",
    "ng": "com net org gov edu sch mil name mobi",
    "ke": "co ac go or ne sc me info",
    "ma": "co ac gov org net press",
    # registrations directly under the TLD
    "de": "", "nl": "", "ch": "", "be": "", "se": "", "dk": "", "fi": "", "cz": "", "sk": "", "si": "", "lt": "",
    "lv": "", "ee": "", "li": "", "lu": "",
}
_GENERIC_SLDS = frozenset("com net org co ac gov edu gob gouv go or ne mil sch ltd plc nic govt gv".split())
_SLD_SETS = {tld: frozenset(v.split()) for tld, v in _SLDS.items()}
# US locality namespace: <state>.us and k12/cc/lib.<state>.us are suffixes (city.ca.us, school.k12.ca.us).
_US_STATES = frozenset("ak al ar as az ca co ct dc de fl ga gu hi ia id il in ks ky la ma md me mi mn mo ms mt nc nd "
                       "ne nh nj nm nv ny oh ok or pa pr ri sc sd tn tx ut va vi vt wa wi wv wy".split())
_US_STATE_SUBS = frozenset(("k12", "cc", "lib"))
_US_SLDS = frozenset(("dni", "fed", "isa", "kids", "nsn"))
# Japanese prefectures are suffixes too (pref.osaka.jp, city.yokohama.kanagawa.jp is not modelled).
_JP_PREFECTURES = frozenset(
    "hokkaido aomori iwate miyagi akita yamagata fukushima ibaraki tochigi gunma saitama chiba tokyo kanagawa niigata "
    "toyama ishikawa fukui yamanashi nagano gifu shizuoka aichi mie shiga kyoto osaka hyogo nara wakayama tottori "
    "shimane okayama hiroshima yamaguchi tokushima kagawa ehime kochi fukuoka saga nagasaki kumamoto oita miyazaki "
    "kagoshima okinawa".split())


def registrable_domain(domain: str) -> tuple[str, bool]:
    """(registrable domain, whether its public suffix has more than one label) for a lower-case domain.

    'mail.acme.co.uk' -> ('acme.co.uk', True); 'eu.corp.example' -> ('corp.example', False);
    'lausd.k12.ca.us' -> ('lausd.k12.ca.us', True). Under a hosting-platform suffix (platforms.PLATFORM_SUFFIXES) the
    tenant label is kept: 'www.phish-kit.github.io' -> ('phish-kit.github.io', False); the second value still
    describes the registry suffix only ('io'). A domain that is itself a suffix is returned unchanged. Heuristic, from
    the tables above and in platforms.py (not the Public Suffix List)."""
    d = (domain or "").strip().rstrip(".").lower()
    labels = d.split(".")
    if len(labels) < 2 or not all(labels):
        return d, False
    if d in _platforms.PLATFORM_SUFFIXES:
        return d, False
    for k in range(min(_platforms.MAX_LABELS, len(labels) - 1), 1, -1):
        if ".".join(labels[-k:]) in _platforms.PLATFORM_SUFFIXES:
            return ".".join(labels[-(k + 1):]), False
    tld, n = labels[-1], 1
    if len(labels) >= 3:
        second = labels[-2]
        if tld == "us":
            if second in _US_STATES:
                n = 3 if len(labels) >= 4 and labels[-3] in _US_STATE_SUBS else 2
            elif second in _US_SLDS:
                n = 2
        elif tld == "jp":
            if second in _SLD_SETS["jp"] or second in _JP_PREFECTURES:
                n = 2
        else:
            slds = _SLD_SETS.get(tld, _GENERIC_SLDS if len(tld) == 2 and tld.isascii() else frozenset())
            if second in slds:
                n = 2
    if len(labels) <= n:
        return d, n > 1
    return ".".join(labels[-(n + 1):]), n > 1


# Registry suffix conventions -> domain type. Matched against the end of the domain; the first match wins. The
# second-level patterns need a label in front (x.gov.uk), so a bare registrable domain such as admin.co is not typed
# by them; real bare domains are listed on their own.
SUFFIX_TYPES = [
    # (regex on the full domain, type, note)
    (r"(^|\.)k12\.[a-z]{2}\.us$", "education", "US K-12 school"),
    (r"(^|\.)edu$", "education", ".edu"),
    (r"\.(edu|ac|sch)\.[a-z]{2}$", "education", "academic second-level domain"),
    (r"(^|\.)gov$", "government", ".gov"),
    (r"(^|\.)mil$", "military", ".mil"),
    (r"\.(gov|gob|go|govt|gv|gouv)\.[a-z]{2}$", "government", "government second-level domain"),
    (r"^(gov|gob|gouv)\.[a-z]{2}$", "government", "national government domain"),
    (r"(^|\.)admin\.ch$", "government", "Swiss federal administration"),
    (r"(^|\.)gc\.ca$", "government", "Government of Canada"),
    (r"\.mil\.[a-z]{2}$", "military", "military second-level domain"),
    (r"(^|\.)nhs\.(uk|net)$", "government", "UK National Health Service"),
    (r"(^|\.)police\.uk$", "government", "UK police"),
    (r"(^|\.)int$", "international organisation", ".int"),
]

# MX host patterns -> mail hosting or filtering provider (matched against the lower-cased MX host)
MX_PROVIDERS = [
    (r"(^|\.)(aspmx\.l\.google\.com|google\.com|googlemail\.com|smtp\.google\.com)$", "Google"),
    (r"\.mail\.protection\.outlook\.com$", "Microsoft 365"),
    (r"(^|\.)(hotmail\.com|outlook\.com|olc\.protection\.outlook\.com)$", "Microsoft consumer (Outlook.com)"),
    (r"(^|\.)(yahoodns\.net|yahoo\.com)$", "Yahoo"),
    (r"(^|\.)(icloud\.com|me\.com|mac\.com)$", "Apple iCloud"),
    (r"(^|\.)(pphosted\.com|ppe-hosted\.com|ppops\.net)$", "Proofpoint"),
    (r"(^|\.)mimecast(-offshore)?\.(com|co\.za)$", "Mimecast"),
    (r"(^|\.)barracudanetworks\.com$", "Barracuda"),
    (r"(^|\.)iphmx\.com$", "Cisco Secure Email"),
    (r"(^|\.)messagelabs\.com$", "Broadcom Email Security (MessageLabs)"),
    (r"(^|\.)trendmicro\.(com|eu)$", "Trend Micro"),
    (r"(^|\.)(sophos\.com|hydra\.sophos\.com)$", "Sophos"),
    (r"(^|\.)(mailcontrol\.com|forcepoint\.com)$", "Forcepoint"),
    (r"(^|\.)zoho\.(com|eu|in)$", "Zoho"),
    (r"(^|\.)protonmail\.ch$", "Proton"),
    (r"(^|\.)(gmx\.net|web\.de)$", "GMX / WEB.DE"),
    (r"(^|\.)(yandex\.(ru|net|com))$", "Yandex"),
    (r"(^|\.)mail\.ru$", "Mail.ru"),
    (r"(^|\.)qq\.com$", "Tencent"),
    (r"(^|\.)(163\.com|126\.com|netease\.com)$", "NetEase"),
    (r"(^|\.)secureserver\.net$", "GoDaddy"),
    (r"(^|\.)kundenserver\.de$", "IONOS"),
    (r"(^|\.)ovh\.net$", "OVHcloud"),
    (r"(^|\.)(registrar-servers\.com|privateemail\.com)$", "Namecheap"),
    (r"(^|\.)hostinger\.(com|io)$", "Hostinger"),
    (r"(^|\.)(t-online\.de)$", "Deutsche Telekom"),
    (r"(^|\.)(orange\.fr|wanadoo\.fr)$", "Orange"),
    (r"(^|\.)(comcast\.net)$", "Comcast"),
    (r"(^|\.)(att\.net|sbcglobal\.net)$", "AT&T"),
]

# Words too common to be read as recipient-specific when a recipient's mailbox name, first name or organisation label
# also appears in a subject: role mailboxes (info@, sales@), first names that are ordinary words (Bill, Will, Mark),
# e-mail and lure vocabulary, and short English words. The function words of every language in lang.py are added
# to this list where it is used (knowledge.common_words()).
COMMON_WORDS = frozenset("""
    mail email e-mail info information online home web net group global service services support news shop store
    team office admin administrator sales contact contacts hello help billing account accounts noreply no-reply
    donotreply do-not-reply test user users the and you your for new now pay bank cloud tech hr it finance secure
    update us me go my to do on in at of or an is be no so up we de la le el da di du en et il un der die das les
    marketing press media jobs job careers career legal compliance privacy abuse postmaster webmaster hostmaster
    reception booking bookings orders order shop shipping delivery returns warehouse invoice invoices invoicing
    payment payments payroll purchasing procurement operations logistics accounting accountant management manager
    director ceo cfo cto coo president secretary assistant school library student students staff faculty principal
    church parish customer customers client clients enquiries enquiry inquiries inquiry feedback general events
    event membership members member notifications notification alerts alert newsletter subscribe unsubscribe verify
    verification confirm password login secure security card credit loan tax refund claim prize winner lottery
    urgent important action required document documents file files shared share drive storage mailbox online digital
    world international national city county state public health care medical clinic hospital dental law office
    family friends post box demo dev sample example hostmaster root sysadmin system systems server servers
    bill will mark grace hope joy faith rose may june april august dawn ray guy art rich frank chase hunter page rob
    sue pat gene jack nick earl jay kit lily iris ivy holly ruby pearl amber crystal sky summer autumn winter spring
    sandy misty penny sunny angel honey star king cook baker smith hall wood young white brown green black gray grey
    price love best rod pierce lane brook dale glen wade reed miles cash bond chance hart sterling major don
    free deal deals offer offers sale gift gifts win bonus reward rewards money wallet crypto coin
    """.split())

# Fixed vocabularies for model-assisted enrichment (the importer rejects anything else).
SECTORS = [
    "government", "military", "education", "healthcare", "financial services", "insurance", "technology",
    "telecommunications", "retail and consumer goods", "manufacturing and industrial", "energy and utilities",
    "transportation and logistics", "media and entertainment", "professional services", "legal",
    "real estate and construction", "hospitality and travel", "non-profit", "religious organisation",
    "agriculture", "pharmaceuticals and life sciences", "consumer email provider", "internet service provider",
    "other", "unknown",
]

INTENTS = [
    "credential phishing", "invoice or payment fraud", "delivery or parcel scam", "account or security alert lure",
    "crypto or investment scam", "extortion", "malware delivery", "advance fee or prize scam", "job or recruitment scam",
    "tech support scam", "marketing or spam", "test or probe message", "legitimate business mail", "other", "unknown",
]
