"""Offline script detection and a small language guesser for short texts such as subject lines.

Script detection uses the Unicode character names and is exact about which scripts occur. The language guess is a
heuristic: script-specific letters decide non-Latin languages, and for Latin-script text it scores common function
words, frequent e-mail vocabulary and diacritics. Short subjects often carry too little text, so every guess comes
with its basis and a confidence, and "und" (undetermined) is returned rather than a forced answer. Compiled
2026-10-09 from general knowledge; see the package docstring.
"""

import functools
import re
import unicodedata

LANG_NAMES = {
    "en": "English", "es": "Spanish", "pt": "Portuguese", "fr": "French", "de": "German", "it": "Italian",
    "nl": "Dutch", "pl": "Polish", "tr": "Turkish", "id": "Indonesian or Malay", "vi": "Vietnamese",
    "ro": "Romanian", "sv": "Swedish", "da": "Danish", "no": "Norwegian", "fi": "Finnish", "cs": "Czech",
    "sk": "Slovak", "hu": "Hungarian", "hr": "Croatian, Serbian or Bosnian (Latin)", "tl": "Tagalog",
    "ru": "Russian", "uk": "Ukrainian", "be": "Belarusian", "bg": "Bulgarian", "sr": "Serbian or Macedonian (Cyrillic)",
    "kk": "Kazakh", "el": "Greek", "he": "Hebrew", "ar": "Arabic", "fa": "Persian", "ur": "Urdu", "zh": "Chinese",
    "ja": "Japanese", "ko": "Korean", "th": "Thai", "hi": "Hindi or another Devanagari language", "bn": "Bengali",
    "ta": "Tamil", "te": "Telugu", "ka": "Georgian", "hy": "Armenian", "am": "Amharic", "km": "Khmer",
    "lo": "Lao", "my": "Burmese", "si": "Sinhala", "gu": "Gujarati", "pa": "Punjabi (Gurmukhi)",
    "und": "undetermined",
}

_SCRIPT_ALIASES = {"CJK": "Han", "IDEOGRAPHIC": "Han", "HIRAGANA": "Kana", "KATAKANA": "Kana",
                   "KATAKANA-HIRAGANA": "Kana"}

# Non-Latin scripts that map to one language (or one main language) on their own.
_SCRIPT_LANG = {
    "Hangul": "ko", "Thai": "th", "Greek": "el", "Hebrew": "he", "Devanagari": "hi", "Bengali": "bn",
    "Tamil": "ta", "Telugu": "te", "Georgian": "ka", "Armenian": "hy", "Ethiopic": "am", "Khmer": "km", "Lao": "lo",
    "Myanmar": "my", "Sinhala": "si", "Gujarati": "gu", "Gurmukhi": "pa",
}

_WORDS = {
    "en": "the and for you your to of in on is are be with this that from our we will please now new account "
          "invoice payment order password update verify important action required notice delivery message "
          "confirm security alert review document shared sign here click today last reminder receipt "
          "statement pending expire expires expired suspended access login mailbox quota exceeded storage full "
          "limit deactivation deactivated unusual activity notification voicemail fax payroll salary bonus "
          "benefits shipment package tracking wire transfer refund tax signature approval approve overdue final "
          "warning dear customer hello it has been was by at an of has have unable failed attempt",
    "es": "el la los las de del que y en un una por para con su sus tu tus es al se lo como más pero "
          "cuenta factura pago pedido contraseña actualizar verificar importante aviso entrega mensaje "
          "confirmar seguridad alerta revisar documento compartido aquí hoy último recordatorio recibo "
          "pendiente vencido suspendida acceso usted estimado nuevo nueva inicio sesión correo buzón clave envío "
          "paquete tarjeta sido",
    "pt": "o a os as de do da dos das que e em um uma por para com seu sua seus suas é ao não mais mas "
          "conta fatura pagamento pedido senha atualizar verificar importante aviso entrega mensagem "
          "confirmar segurança alerta revisar documento compartilhado aqui hoje último lembrete recibo "
          "pendente vencida suspensa acesso você prezado boleto câmara prefeitura encomenda cartão",
    "fr": "le la les de des du que et en un une pour par avec votre vos est au aux sur ne pas plus mais "
          "compte facture paiement commande mot passe mettre jour vérifier important avis livraison "
          "message confirmer sécurité alerte document partagé ici aujourd hui dernier rappel reçu "
          "attente expiré suspendu accès vous cher impôt impôts avis remboursement contrôle hôpital rendez "
          "connaître droits colis nouveau nouvelle connexion expire carte santé assurance maladie amende",
    "de": "der die das und den dem des ein eine einen für mit von zu ist im auf nicht ihr ihre ihren sie "
          "wir uns bitte jetzt neue konto rechnung zahlung bestellung passwort kennwort aktualisieren "
          "bestätigen wichtig hinweis lieferung nachricht sicherheit warnung überprüfen dokument geteilt "
          "hier heute letzte erinnerung quittung ausstehend abgelaufen gesperrt zugang sehr geehrte neues neuer "
          "ihrem ihrer ihres postfach paket sendung anmeldung",
    "it": "il lo la i gli le di del della che e in un una per con il suo sua tuo tua è al non più ma "
          "conto fattura pagamento ordine password aggiornare verificare importante avviso consegna "
          "messaggio confermare sicurezza avviso documento condiviso qui oggi ultimo promemoria ricevuta "
          "sospeso accesso gentile nuovo nuova posta casella pacco spedizione",
    "nl": "de het een en van in op is te voor met uw je jouw niet zijn wij ons nu nieuwe account rekening "
          "factuur betaling bestelling wachtwoord bijwerken verifiëren belangrijk bericht levering "
          "bevestigen beveiliging waarschuwing document gedeeld hier vandaag laatste herinnering "
          "ontvangstbewijs verlopen geblokkeerd toegang beste geachte vereist inloggen pakket nieuw",
    "pl": "i w na z do nie się że jest to od dla po przez twoje twoja twój pan pani konto faktura płatność "
          "zamówienie hasło aktualizacja zweryfikuj ważne powiadomienie dostawa wiadomość potwierdź "
          "bezpieczeństwo alert dokument udostępniony tutaj dzisiaj ostatnie przypomnienie paragon "
          "oczekujące wygasło zawieszone dostęp szanowny",
    "tr": "ve bir bu için ile da de ne çok daha sizin hesabınız hesap fatura ödeme sipariş şifre "
          "güncelleme doğrula önemli bildirim teslimat mesaj onayla güvenlik uyarı belge paylaşıldı "
          "burada bugün son hatırlatma makbuz bekleyen süresi doldu askıya erişim sayın değerli",
    "id": "dan yang di ke dari untuk dengan ini itu anda kami akun tagihan pembayaran pesanan kata sandi "
          "perbarui verifikasi penting pemberitahuan pengiriman pesan konfirmasi keamanan peringatan "
          "dokumen dibagikan sini hari terakhir pengingat kuitansi tertunda kedaluwarsa ditangguhkan akses",
    "vi": "và của là có cho với không này được bạn tài khoản hóa đơn thanh toán đơn hàng mật khẩu cập "
          "nhật xác minh quan trọng thông báo giao hàng tin nhắn bảo mật cảnh báo tài liệu",
    "ro": "și în la cu de pe pentru este nu un o contul dumneavoastră factură plată comandă parola "
          "actualizare verificare important notificare livrare mesaj confirmare securitate alertă document",
    "sv": "och att det som en är på för med av till inte din ditt dina vi nu konto faktura betalning "
          "beställning lösenord uppdatera verifiera viktigt meddelande leverans bekräfta säkerhet "
          "varning dokument delat här idag sista påminnelse kvitto",
    "da": "og at det som en er på for med af til ikke din dit dine vi nu konto faktura betaling ordre "
          "adgangskode opdater bekræft vigtigt besked levering sikkerhed advarsel dokument delt her i dag "
          "sidste påmindelse kvittering",
    "no": "og at det som en er på for med av til ikke din ditt dine vi nå konto faktura betaling ordre "
          "passord oppdater bekreft viktig melding levering sikkerhet advarsel dokument delt her i dag "
          "siste påminnelse kvittering",
    "fi": "ja on että ei se tämä sinun teidän tili lasku maksu tilaus salasana päivitä vahvista tärkeä "
          "ilmoitus toimitus viesti turvallisuus varoitus asiakirja jaettu tänään viimeinen muistutus kuitti",
    "cs": "a v na je se že to s z do pro od váš vaše účet faktura platba objednávka heslo aktualizace "
          "ověřit důležité oznámení doručení zpráva potvrdit zabezpečení upozornění dokument dnes vážený",
    "sk": "a v na je sa že to s z do pre od váš vaša účet faktúra platba objednávka heslo aktualizácia "
          "overiť dôležité oznámenie doručenie správa potvrdiť zabezpečenie upozornenie dokument dnes vážený",
    "hu": "a az és egy hogy nem is van a ön az ön fiók számla fizetés rendelés jelszó frissítés "
          "ellenőrzés fontos értesítés kézbesítés üzenet megerősítés biztonság figyelmeztetés dokumentum "
          "ma utolsó emlékeztető tisztelt",
    "hr": "i u na je se da za od s sa vaš vaša račun faktura plaćanje narudžba lozinka ažuriranje "
          "potvrdite važno obavijest dostava poruka sigurnost upozorenje dokument danas poštovani",
    "tl": "ang ng mga sa na at ay para ito iyong inyong ka po kayo account bayad",
}
_WORD_SETS = {lang: set(words.split()) for lang, words in _WORDS.items()}
ALL_WORDS = frozenset(w for words in _WORD_SETS.values() for w in words)
_LANGS_BY_WORD: dict[str, list[str]] = {}   # word -> the languages whose word list holds it
for _lang, _words in _WORD_SETS.items():
    for _w in _words:
        _LANGS_BY_WORD.setdefault(_w, []).append(_lang)

# Letters that point at one Latin-script language (weight 2 each, counted once per distinct letter). Letters shared
# with a common language are left out: ô is also French and Portuguese, â and î are also French (â Portuguese too).
_LETTERS = {
    "es": "ñ¿¡", "pt": "ãõ", "fr": "œ", "de": "ß", "pl": "łąęśźżń", "tr": "ığş", "ro": "ășț",
    "cs": "ěřů", "sk": "ľĺŕ", "hu": "őű", "hr": "đ", "vi": "ơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ",
    "sv": "", "da": "ø", "no": "ø", "fi": "",
}
_LETTER_LANGS: dict[str, list[str]] = {}   # language-specific letter -> the languages it points at
for _lang in _WORD_SETS:
    for _ch in set(_LETTERS.get(_lang, "")):
        _LETTER_LANGS.setdefault(_ch, []).append(_lang)
# English words that subjects in other languages often borrow. They do not count for English when another
# language's own words or letters also match ('Neues Login auf Ihrem Account' is German).
_LOANWORDS = set("account accounts update login logon security alert password mailbox online email mail newsletter app "
                 "cloud link team support service info web ok".split())
_TOKEN = re.compile(r"[^\W\d_]+", re.UNICODE)
_RU_WORDS = set("ваш ваша ваше вы для это был была заказ оплата счёт счет пароль аккаунт уведомление срочно".split())
_FA_WORDS = set("شما است را این برای از به که با شد".split())
_AR_WORDS = set("في من على إلى الى تم هذا عن مع حسابك".split())


@functools.lru_cache(maxsize=65536)
def _script_of(ch: str) -> str | None:
    """The script of a letter (from its character name); None for anything that is not a letter."""
    if not ch.isalpha():
        return None
    try:
        words = unicodedata.name(ch).split(" ")
    except ValueError:
        return None
    first = words[1] if words[0] in ("HALFWIDTH", "FULLWIDTH") and len(words) > 1 else words[0]
    return _SCRIPT_ALIASES.get(first, first.title())


def scripts(text: str) -> dict[str, int]:
    """Letter count per Unicode script (from character names), ignoring digits, punctuation and symbols."""
    return dict(_scripts(text or ""))


@functools.lru_cache(maxsize=256)   # guess() and main_script() usually ask about the same text one after the other
def _scripts(text: str) -> tuple:
    out: dict[str, int] = {}
    for ch in unicodedata.normalize("NFKC", text):
        script = _script_of(ch)
        if script is not None:
            out[script] = out.get(script, 0) + 1
    return tuple(out.items())


def main_script(text: str) -> str:
    sc = scripts(text)
    if not sc:
        return "none"
    best = sorted(sc.items(), key=lambda kv: (-kv[1], kv[0]))
    if len(best) > 1 and best[1][1] * 4 >= best[0][1]:
        return "mixed: " + ", ".join(k for k, _ in best[:3])
    return best[0][0]


def guess(text: str) -> tuple[str, str, str]:
    """Return (language code, confidence high|medium|low, basis). 'und' when there is not enough evidence."""
    text = unicodedata.normalize("NFKC", text or "")
    sc = scripts(text)
    if not sc:
        return "und", "low", "no letters"
    total = sum(sc.values())
    if sc.get("Kana"):
        return "ja", "high", "Japanese kana present"
    if sc.get("Han", 0) * 2 >= total:
        return "zh", "medium", "Han characters without kana (could also be Japanese kanji only)"
    if sc.get("Hangul", 0) * 2 >= total:
        return "ko", "high", "Hangul script"
    for script, lang in _SCRIPT_LANG.items():
        if sc.get(script, 0) * 2 >= total:
            conf = "medium" if lang in ("hi", "he", "el") else "high"
            if lang == "hi":
                return lang, conf, "Devanagari script (Hindi, Marathi, Nepali and others use it)"
            return lang, conf, f"{script} script"
    if sc.get("Arabic", 0) * 2 >= total:
        if re.search("[ٹڈڑںےۓ]", text):
            return "ur", "medium", "Arabic script with Urdu-specific letters"
        if re.search("[پچژگ]", text):
            return "fa", "medium", "Arabic script with Persian-specific letters"
        words = set(_TOKEN.findall(text))
        if words & _FA_WORDS and not words & _AR_WORDS:
            return "fa", "medium", "Arabic script with common Persian words"
        if words & _AR_WORDS and not words & _FA_WORDS:
            return "ar", "medium", "Arabic script with common Arabic words"
        return "ar", "low", "Arabic script (Persian and Urdu share it; no letters or words specific to them found)"
    if sc.get("Cyrillic", 0) * 2 >= total:
        low = text.lower()
        if re.search("[ґєії]", low):
            return "uk", "medium", "Cyrillic with Ukrainian-specific letters"
        if "ў" in low:
            return "be", "medium", "Cyrillic with the Belarusian letter ў"
        if re.search("[ђјљњћџѓќѕ]", low):
            return "sr", "medium", "Cyrillic with Serbian or Macedonian letters"
        if re.search("[әғқңөұүһ]", low):
            return "kk", "medium", "Cyrillic with Kazakh letters"
        if re.search("[ыэё]", low):
            return "ru", "medium", "Cyrillic with letters used in Russian (ы, э or ё)"
        if "ъ" in low and not re.search("[ыэё]", low):
            return "bg", "low", "Cyrillic with ъ and without ы/э/ё (Bulgarian pattern)"
        if set(_TOKEN.findall(low)) & _RU_WORDS:
            return "ru", "medium", "Cyrillic with common Russian words"
        return "ru", "low", "Cyrillic script (no letters specific to another language found)"
    if sc.get("Latin", 0) * 2 < total:
        top = max(sc.items(), key=lambda kv: kv[1])[0]
        return "und", "low", f"{top} script not mapped to a language"
    tokens = [t.lower() for t in _TOKEN.findall(text)]
    low = text.lower()
    scores: dict[str, int] = {}
    hits: dict[str, list[str]] = {}
    found_by: dict[str, list[str]] = {}
    letters_by: dict[str, set[str]] = {}
    for t in tokens:
        for lang in _LANGS_BY_WORD.get(t, ()):
            found_by.setdefault(lang, []).append(t)
    for ch in _LETTER_LANGS.keys() & set(low):
        for lang in _LETTER_LANGS[ch]:
            letters_by.setdefault(lang, set()).add(ch)
    for lang in found_by.keys() | letters_by.keys():
        found_by.setdefault(lang, [])
        letters_by.setdefault(lang, set())
    # Evidence for another language: its letters, or its words that are not English words too ('in', 'de' ...).
    other = any(lang != "en" and (letters_by[lang] or any(t not in _WORD_SETS["en"] and t not in _LOANWORDS
                                                          for t in found))
                for lang, found in found_by.items())
    if other and "en" in found_by:
        found_by["en"] = [t for t in found_by["en"] if t not in _LOANWORDS]
    for lang, found in found_by.items():
        score = len(found) + 2 * len(letters_by[lang])
        if score:
            scores[lang] = score
            hits[lang] = sorted(set(found))[:5] + sorted(letters_by[lang])
    if not scores:
        return "und", "low", "Latin script; no known words or language-specific letters"
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    best, s1 = ranked[0]
    s2 = ranked[1][1] if len(ranked) > 1 else 0
    if s1 == s2:
        tied = [k for k, v in ranked if v == s1]
        return "und", "low", "Latin script; tie between " + ", ".join(tied)
    conf = "high" if s1 >= 4 and s1 - s2 >= 2 else "medium" if s1 >= 2 and s1 - s2 >= 1 else "low"
    if not found_by[best]:
        conf = "low"   # letters only, no words: one diacritic is weak evidence
    return best, conf, "Latin script; matched " + ", ".join(hits[best])


def name(code: str) -> str:
    return LANG_NAMES.get(code, code)
