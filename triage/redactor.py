"""Personal-data masking for German free text, plus an independent leftover check.

Redaction lowers exposure. It does not make the text anonymous.
"""

import re
import unicodedata
from dataclasses import dataclass

from .schema import DISTRICTS, PII_TYPES

# --- Normalisation -------------------------------------------------------------------------


def normalize(text: str) -> str:
    """NFC, plus removal of invisible characters and odd spaces that could hide a number."""
    text = unicodedata.normalize("NFC", text).replace("\r\n", "\n").replace("\r", "\n")
    out = []
    for ch in text:
        category = unicodedata.category(ch)
        if ch in "\n\t":
            out.append(ch)
        elif ch in "＠﹫":  # full-width and small "@" would otherwise hide an email address
            out.append("@")
        elif category in ("Cf", "Cc"):
            continue
        elif category in ("Zs", "Zl", "Zp"):
            out.append(" ")
        else:
            out.append(ch)
    return unicodedata.normalize("NFC", "".join(out))


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    type: str


@dataclass(frozen=True)
class Redaction:
    text: str
    types: tuple            # one entry per placeholder, in reading order
    special_category: bool  # GDPR Art. 9 data was present
    leftovers: tuple        # what the independent check still found


# --- Structured patterns -------------------------------------------------------------------

_DASH = "\\-\u2010-\u2015"
IBAN_DE = re.compile(r"\b[Dd][Ee][ ]?\d{2}(?:[ .\-]?\d){12,}")
IBAN_OTHER = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")

_AT = r"(?:@|\(at\)|\[at\]|\{at\}|\(ät\)|\[ät\])"
_DOT = r"(?:\.|[ \t]+\.[ \t]+|[ \t]*(?:\(dot\)|\[dot\]|\(punkt\)|\[punkt\])[ \t]*)"
EMAILS = (
    re.compile(rf"(?<![\w.+%\-])(?:[\w+%\-]+{_DOT})*[\w+%\-]+[ \t]*{_AT}[ \t]*[\w\-]+(?:{_DOT}[\w\-]+)+", re.I),
    # Letter by letter: "e r i k a . m u s t e r @ example . de", also with a spaced domain.
    re.compile(
        rf"(?<!\S)(?:[\w.%+\-][ \t]+){{3,}}{_AT}[ \t]*"
        rf"(?:(?:[\w\-][ \t]+){{2,}}\.[ \t]*\w(?:[ \t]\w)+(?!\w)|[\w\-]+(?:{_DOT}[\w\-]+)+)", re.I),
    re.compile(r"(?<![\w.])[\w.+\-]+[ ]+(?:at|ät)[ ]+[\w\-]+[ ]*(?:\.|[ ](?:punkt|dot)[ ])[ ]*[a-z]{2,}\b", re.I),
)

PHONE = re.compile(rf"(?<!\w)\(?(?:\+\d{{1,3}}|00\d{{2}}|0)(?:[ \t/.(){_DASH}]{{0,3}}\d){{6,}}")
PHONE_LABELLED = re.compile(
    rf"\b(?:Tel|Telefon|Telefonnummer|Handy|Handynummer|Mobil|Mobilnummer|Festnetz|Fax|Rufnummer|Nummer|Durchwahl)\b"
    rf"[.: ]*(?:(?:ist|lautet|Nr\.?|unter)[: ]*)?(\d(?:[ /{_DASH}]{{0,3}}\d){{4,}})", re.I)
_DIGIT = r"(?:null|eins|zwei|zwo|drei|vier|fünf|fuenf|sechs|sieben|acht|neun)"
PHONE_WORDS = re.compile(rf"\b{_DIGIT}(?:[\s,\-]*{_DIGIT}){{6,}}\b", re.I)

_MONTH = (r"(?:Januar|Februar|März|April|Mai|Juni|Juli|August|September|Oktober|November|"
          r"Dezember)")
_DATE = rf"(?:\d{{1,2}}\.[ ]?\d{{1,2}}\.[ ]?\d{{2,4}}|\d{{1,2}}\.[ ]?{_MONTH}[ ]?\d{{2,4}}|\d{{4}}-\d{{2}}-\d{{2}})"
DATE_OF_BIRTH = re.compile(rf"\b(?:geb\.?|geboren|Geburtsdatum|Geburtstag|Geb\.-Dat\.?)[ :]*(?:ist|am)?[ :]*({_DATE})", re.I)
# "Ich bin am 03.04.1961 geboren": the date comes first.
DATE_OF_BIRTH_BEFORE = re.compile(rf"\b({_DATE})[ ]+(?:geboren|geb\.)", re.I)

GOV_ID = re.compile(
    r"\b(?i:Steuer-?ID|Steuer-?Identifikationsnummer|Steuernummer|IdNr\.?|Sozialversicherungsnummer|"
    r"SV-Nummer|Rentenversicherungsnummer|Personalausweis(?:nummer)?|Ausweisnummer|Ausweis-?Nr|"
    r"Reisepass(?:nummer)?)[ .:\-]*(?i:Nr\.?|Nummer|ist|lautet)?[ :]*"
    r"((?=[A-Z0-9 /]{0,14}\d)[A-Z0-9](?:[ /]?[A-Z0-9]){7,13})\b")

# German licence-plate district codes. Unlisted codes are still caught after "Kennzeichen".
DISTRICT_CODES = frozenset("""
A AA AB ABG ABI AC AE AH AIB AIC AK ALF ALZ AM AN ANA ANG ANK AÖ AP APD ARN ART AS ASL ASZ AT AU AUR AW AZ AZE
B BA BAD BAR BB BBG BBL BC BCH BD BE BED BER BF BGD BGL BH BI BID BIN BIR BIT BIW BK BKS BL BLB BLK BM BN BNA BO
BOG BOH BOR BOT BP BRA BRB BRG BRI BRK BRL BRV BS BSB BSK BT BTF BÜD BÜS BÜZ BW BWL BYL BZ BZA
C CA CAS CB CE CHA CLP CLZ CO COC COE CR CUX CW D DA DAH DAN DAU DB DBR DD DE DEG DEL DGF DH DI DIL DIN DIZ DKB DL
DLG DM DN DO DON DU DUD DÜW DW DZ E EA EB EBE EBN EBS ECK ED EE EF EG EH EI EIC EIL EIN EIS EL EM EMD EMS EN ER ERB
ERH ERK ERZ ES ESB ESW EU EUT EW F FB FD FDB FDS FEU FF FFB FG FH FI FKB FL FLÖ FN FO FOR FR FRG FRI FRW FS FT FTL FÜ
FÜS FW FZ G GA GAN GAP GC GD GDB GE GEL GEM GEO GER GF GG GHA GHC GI GK GL GLA GM GMN GN GNT GÖ GOA GOH GP GR GRA GRH
GRI GRM GRZ GS GT GTH GÜ GUB GUN GV GVM GW GZ H HA HAB HAL HAM HAS HB HBN HBS HC HCH HD HDH HDL HE HEB HEF HEI HEL
HER HET HF HG HGN HGW HH HHM HI HIG HIP HK HL HM HMÜ HN HO HOG HOH HOL HOM HOR HÖS HOT HP HR HRO HS HSK HST HU HUN
HUS HV HVL HWI HX HY HZ IGB IK IL ILL IN IS IZ J JB JE JL JÜL K KA KB KC KE KEH KEL KEM KF KG KH KI KIB KK KL KLE KLZ
KM KN KO KÖN KÖT KÖZ KR KRU KS KT KU KÜN KUS KW KY KYF L LA LAN LAU LB LBS LBZ LC LD LDK LDS LEO LER LEV LF LG LH LI
LIB LIF LIP LL LM LN LÖ LÖB LOS LP LR LRO LSA LSN LSZ LU LÜN LUP LWL M MA MAB MAI MAK MAL MB MC MD ME MED MEG MEI MEK
MEL MER MET MG MGH MGN MH MHL MI MIL MK MKK ML MM MN MO MOD MOL MON MOS MQ MR MS MSE MSH MSP MST MTK MTL MÜ MÜB MÜR
MVL MW MY MYK MZ MZG N NAB NAI NAU NB ND NDH NE NEA NEB NEC NEN NES NEU NEW NF NH NI NK NL NM NMB NMS NÖ NOH NOL NOM
NOR NP NR NRW NT NU NVP NW NWM NY NZ OA OAL OB OBB OBG OC OCH OD OE OF OG OH OHA ÖHR OHV OHZ OK OL OP OPR OR OS OSL
OTW OVI OVL OVP P PA PAF PAN PAR PB PCH PE PEG PF PI PIR PL PLÖ PM PN PR PRÜ PS PW PZ QFT QLB R RA RC RD RDG RE REG REH
REI RG RH RI RID RIE RL RM RN RO ROD ROF ROK ROL ROS ROT ROW RP RPL RS RSL RT RU RÜD RÜG RV RW RZ S SAB SAD SAL SAN
SAW SB SBG SBK SC SCZ SDH SDL SDT SE SEB SEE SEF SEL SFB SFT SG SGH SH SHA SHG SHK SHL SI SIG SIM SK SL SLE SLF SLK
SLN SLS SLÜ SLZ SM SMÜ SN SO SOB SOG SOK SÖM SON SP SPB SPN SR SRB SRO ST STA STB STD STE STL STO SU SUL SÜW SW SWA SY
SZ SZB TBB TDO TE TET TF TG THL THW TIR TO TÖL TP TR TS TT TÜ TUT UE UEM UER UFF UH UL UM UN USI V VAI VB VEC VER VG VIB
VIE VK VOH VR VS W WA WAF WAK WAN WAR WAT WB WBS WDA WE WEB WEG WEL WEN WER WES WF WG WHV WI WIL WIS WIT WIZ WK WL WLG
WM WMS WN WND WO WOB WOH WOL WOR WOS WR WRN WS WSF WST WSW WT WTL WTM WÜ WUG WÜM WUN WUR WW WZ WZL X Y Z ZE ZEL ZI ZIG
ZP ZR ZW ZZ
""".split())
_PLATE_BODY = r"[A-ZÄÖÜ]{1,3}(?:[ ]?[\-\u2010-\u2015:·][ ]?|[ ])[A-Z]{1,2}[ \-]{0,2}\d{1,4}[EH]?\b"
PLATE = re.compile(rf"\b{_PLATE_BODY}")
PLATE_LABELLED = re.compile(
    r"\b(?:Kennzeichen|Nummernschild|Kfz-Kennzeichen)\b[ :]*(?:ist|lautet|war)?[ :]*"
    r"([A-ZÄÖÜ]{1,3}[ :·\-\u2010-\u2015]{0,3}[A-Z]{1,2}[ \-]{0,2}\d{1,4}[EH]?)\b", re.I)
PLATE_LOCAL = re.compile(r"\b(?:HRO|LRO|DBR|GÜ|NWM|HWI)[ \-]{0,2}[A-Z]{1,2}[ \-]{0,2}\d{1,4}[EH]?\b", re.I)

LAMP_ID = re.compile(r"\bLP[ ]?\d{1,3}(?:[-/]\d{1,3})+")


def _blank(pattern: re.Pattern, text: str) -> str:
    """Hide dates and lamp numbers from the digit patterns without shifting positions."""
    return pattern.sub(lambda m: "\x00" * len(m.group()), text)


def _mod97_ok(candidate: str) -> bool:
    s = candidate.replace(" ", "")
    if len(s) < 15:
        return False
    digits = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(digits) % 97 == 1


def _structured(text: str) -> list:
    spans = [Span(*m.span(), "IBAN_DE") for m in IBAN_DE.finditer(text)]
    for m in IBAN_OTHER.finditer(text):
        for end in range(m.end(), m.start() + 14, -1):
            if text[end - 1] != " " and _mod97_ok(text[m.start():end]):
                spans.append(Span(m.start(), end, "IBAN_DE"))
                break
    for pattern in EMAILS:
        spans += [Span(*m.span(), "EMAIL") for m in pattern.finditer(text)]
    spans += [Span(*m.span(1), "GOV_ID_DE") for m in GOV_ID.finditer(text)]
    for pattern in (DATE_OF_BIRTH, DATE_OF_BIRTH_BEFORE):
        spans += [Span(*m.span(1), "DATE_OF_BIRTH") for m in pattern.finditer(text)]

    digits = _blank(LAMP_ID, _blank(re.compile(rf"\b{_DATE}"), text))
    spans += [Span(*m.span(), "PHONE_DE") for m in PHONE.finditer(digits)]
    spans += [Span(*m.span(1), "PHONE_DE") for m in PHONE_LABELLED.finditer(digits)]
    spans += [Span(*m.span(), "PHONE_DE") for m in PHONE_WORDS.finditer(text)]

    for m in PLATE.finditer(text):
        if re.match(r"[A-ZÄÖÜ]+", m.group()).group() in DISTRICT_CODES:
            spans.append(Span(*m.span(), "LICENSE_PLATE_DE"))
    spans += [Span(*m.span(1), "LICENSE_PLATE_DE") for m in PLATE_LABELLED.finditer(text)]
    spans += [Span(*m.span(), "LICENSE_PLATE_DE") for m in PLATE_LOCAL.finditer(text)]
    return spans


# --- Streets and addresses -----------------------------------------------------------------

_SUFFIX = r"(?i:stra(?:ß|ss)e|str\.|allee|weg|platz|ring|gasse|damm|ufer|chaussee|brink|steig)"
STREET_WORD = re.compile(rf"(?:^|[\w\-]){_SUFFIX}$|^{_SUFFIX}$")
GENERIC_PLACES = frozenset("""
straße strasse weg platz allee ring gasse damm ufer steig fußweg fussweg radweg gehweg privatweg waldweg feldweg
schulweg heimweg rückweg hinweg umweg arbeitsweg parkplatz spielplatz sportplatz bolzplatz stellplatz wendeplatz
containerplatz containerstellplatz mülltonnenstellplatz sperrmüllplatz vorplatz arbeitsplatz sitzplatz grillplatz
behindertenparkplatz bürgersteig bahnsteig einbahnstraße nebenstraße seitenstraße hauptverkehrsstraße spielstraße
fahrradstraße durchgangsstraße wohnstraße hauptweg nebenweg verbindungsweg uferweg fahrweg wanderweg
""".split())
ADDRESS = re.compile(
    rf"(?<![\w\-])(?:(?:[A-ZÄÖÜ][\w\-]*[ ]){{0,2}}(?:[A-ZÄÖÜ][\w\-]*?)?{_SUFFIX}"
    rf"|Stra(?:ß|ss)e de[rsn] [A-ZÄÖÜ]\w+(?: [A-ZÄÖÜ]\w+)?)"
    rf"[ ]*\d{{1,4}}(?:[ ]?[a-zA-Z])?(?:[ ]?[\-–/][ ]?\d{{1,4}}[a-z]?)?\b")
_FLOOR_PART = (r"(?:(?:Wohnung|Whg\.?|App\.?|Appartement)(?:[ ]*(?:Nr\.?)?[ ]*\d{1,3}(?!\d))?\.?"
               r"|\d{1,2}\.[ ]*(?:OG|Stock|Etage|Obergeschoss)|EG|DG|OG|Erdgeschoss|Dachgeschoss"
               r"|Hinterhaus|links|rechts|mitte|\d{5}[ ]+[A-ZÄÖÜ][\w\-]+)(?!\w)")
FLOOR_AFTER = re.compile(rf"(?:[ ,;/]*{_FLOOR_PART})*")
FLOOR_BEFORE = re.compile(rf"{_FLOOR_PART}(?:[ ,;/]*{_FLOOR_PART})*[ ,;/]*$")
PRIVATE_CUE = re.compile(
    r"\b(?:ich wohne|wir wohnen|wohne ich|wohnen wir|wohnhaft|wohnt|meine[r]? Adresse|Anschrift|"
    r"Absender|Wohnung|mein(?:em|es)? Haus|bei mir zu ?Hause)\b", re.I)
CUED_ADDRESS = re.compile(
    r"\b(?i:ich wohne|wir wohnen|wohnhaft|Anschrift|meine Adresse|Absender)[ :]*(?:ist[ ])?"
    r"(?:(?:in|im|am|an|Am|Im|An|In|Zum|Zur)[ ])?(?:(?:der|dem|den)[ ])?"
    r"((?:[A-ZÄÖÜ][\w\-]+[ ]){1,3}\d{1,4}[a-z]?)\b")
NAME_TO_ADDRESS = re.compile(
    rf"^[\s,;:(\-]*(?:{_FLOOR_PART}[\s,;)]*)*(?:(?:aus|wohnt in|wohnhaft in|in)[ ](?:der|dem)[ ])?$")

CLOSING = re.compile(
    r"\b(?:(?i:mit (?:freundlichen|besten|lieben) grüßen|(?:freundliche|viele|beste|liebe|herzliche|schöne) grüße)"
    r"|MfG|mfg|LG|VG|Grüße|Gruß|Hochachtungsvoll)\b")


def is_street_word(word: str) -> bool:
    # WORD drops the dot of "Str.", so the bare abbreviation counts as well.
    return bool(STREET_WORD.search(word)) or word.lower().endswith("str")


# --- Names ---------------------------------------------------------------------------------

WORD = re.compile(r"[^\W\d_]+(?:[-'’][^\W\d_]+)*")
PARTICLES = frozenset({"von", "van", "zu", "de", "der", "den", "di", "da", "el", "al"})
TITLES = re.compile(
    r"\b(?:Herrn?|Frau|Hr\.|Fr\.|Familie|Fam\.|Dr\.|Prof\.|Kontoinhaber(?:in)?|Nachbar(?:in|n)?|"
    r"(?:Mein|mein) Name ist|(?:Ich|ich) heiße)[ ]*:?[ ]+"
    r"|\b(?:Name|Von|Absender(?:in)?|Ansprechpartner(?:in)?|Vorname|Nachname)[ ]*:[ ]*")
ROLE = re.compile(r"(?:Dr\.|Prof\.|med\.|Herrn?|Frau|(?:Ober)?[Bb]ürgermeister(?:in)?|Senator(?:in)?|Amtsleiter(?:in)?)[ ]+")
I_AM = re.compile(r"\b[Ii]ch bin (?:(?:der|die) )?")
GIVEN_NAMES = frozenset("""
Achim Adam Ahmed Alexander Alexandra Ali Andrea Andreas Angela Angelika Anja Anke Anna Anne Annette Antje Anton Arne
Astrid Axel Ayse Barbara Bastian Beate Ben Benjamin Bernd Bernhard Bettina Birgit Björn Brigitte Britta Burkhard
Carina Carla Carmen Carsten Christa Christian Christiane Christina Christine Christoph Claudia Clara Cornelia Daniel
Daniela David Dennis Detlef Diana Dieter Dietmar Dirk Dominik Doris Dorothea Eberhard Eckhard Edith Elena Elisabeth
Elke Ella Emil Emilia Emily Emma Erich Erik Erika Erwin Eva Fabian Fatma Felix Finn Florian Frank Franz Franziska
Friedrich Fritz Gabriele Georg Gerd Gerda Gerhard Gertrud Gisela Gudrun Günter Günther Hanna Hannah Hannelore Hans
Harald Hartmut Heike Heiko Heinrich Heinz Helga Helmut Henning Henrik Herbert Hermann Hildegard Holger Horst Hubert
Ilona Ines Inge Ingeborg Ingo Ingrid Irina Iris Irmgard Isabel Ivan Jacqueline Jakob Jan Jana Janina Jannik Jens Jessica
Joachim Jochen Johanna Johannes Jonas Jörg Josef Julia Julian Jürgen Jutta Kai Karin Karl Karl-Heinz Karsten Katharina
Kathrin Katja Katrin Kerstin Kevin Kirsten Klaus Konrad Kristin Kristina Kurt Lars Laura Lea Lena Leon Leonie Lisa
Lothar Louis Luca Lukas Luisa Lutz Maik Manfred Manuel Manuela Marcel Marco Marcus Margarete Margit Maria Marie Marina
Mario Marion Markus Marlies Martha Martin Martina Mathias Matthias Max Maximilian Mehmet Melanie Mia Michael Michaela
Mike Mohamed Mohammed Monika Moritz Mustafa Nadine Natalia Natascha Nico Nicole Nils Nina Noah Norbert Olaf Oleksandr
Olga Oliver Oskar Otto Patricia Patrick Paul Paula Peter Petra Philipp Rainer Ralf Ramona Regina Reinhard Renate René
Rita Robert Roland Rolf Ronny Rosemarie Roswitha Rudolf Rüdiger Ruth Sabine Sabrina Sandra Sara Sarah Sascha Sebastian
Siegfried Sigrid Silke Silvia Simon Simone Sofia Sonja Sophie Stefan Stefanie Steffen Stephan Stephanie Susanne Sven
Svenja Svetlana Sylvia Tanja Thomas Thorsten Tim Timo Tobias Tom Torsten Udo Ulf Ulrich Ulrike Ursula Ute Uwe Vanessa
Vera Veronika Viktor Volker Walter Waltraud Werner Wilhelm Wolfgang Yvonne Yusuf
""".split())
NON_NAMES = frozenset("""
ich sie er es wir ihr ihre ihren ihrem mein meine unser unsere der die das den dem ein eine einen einer dies diese dieser
in im am an auf aus bei bitte danke dank vielen viele hallo moin guten tag morgen abend sehr geehrte damen herren
telefon tel handy mobil email e-mail mail nummer rückruf rückruf kontakt kontaktdaten adresse anschrift absender wohnung
hier da dort und oder wenn falls seit heute gestern nun jetzt anwohner anwohnerin bürger bürgerin nachbar nachbarin
nachbarn nachbarschaft kinder leute mitte anfang ende stadt rostock hansestadt rathaus amt bauhof stadtamt tiefbauamt
ordnungsamt laterne laternen straßenlaterne lampe ampel container papierkorb schlagloch müll sperrmüll spielplatz
schaukel baum bäume ast parkbank bank schild auto fahrzeug kennzeichen meldung ticket hinweis system betreff datum
bürgermeister bürgermeisterin oberbürgermeister oberbürgermeisterin doktor hausmeister hausverwaltung rückfragen
rentner rentnerin mieter mieterin mutter vater student studentin kreuzung ecke haltestelle schule kita nord süd ost
west stadthafen hafen warnow post polizei feuerwehr info service
""".split()) | {w.lower() for d in DISTRICTS for w in d.split()}


def _is_non_name(word: str) -> bool:
    return word.lower() in NON_NAMES or is_street_word(word)


def _name_run(text: str, pos: int, limit: int = 3):
    """Read up to `limit` capitalised name words from `pos`. Returns (end, words) or None."""
    words, end, p = [], pos, pos
    while len(words) < limit:
        m = WORD.match(text, p)
        if not m:
            break
        word = m.group()
        if word in PARTICLES and text[m.end():m.end() + 1] == " ":
            p = m.end() + 1
            continue
        if is_street_word(word):
            return None  # "Max Planck Straße" is a place, not a person
        if not word[0].isupper() or _is_non_name(word):
            break
        words.append(word)
        end = m.end()
        if len(word) == 1 and text[end:end + 1] == ".":
            end += 1
        if text[end:end + 1] != " ":
            break
        p = end + 1
    return (end, words) if words else None


def _names(text: str, contacts: list) -> list:
    found = []

    def add(start, run, minimum=1):
        if run and len(run[1]) >= minimum:
            found.append((start, run[0], run[1]))

    for m in TITLES.finditer(text):
        pos = m.end()
        while role := ROLE.match(text, pos):
            pos = role.end()
        add(pos, _name_run(text, pos))
    for m in I_AM.finditer(text):
        run = _name_run(text, m.end())
        add(m.end(), run, 1 if run and run[1][0] in GIVEN_NAMES else 2)
    for m in WORD.finditer(text):
        if m.group().title() in GIVEN_NAMES and m.group()[0].isupper():
            add(m.start(), _name_run(text, m.start()), 2)
    # Signature: up to two lines after a closing formula.
    for m in CLOSING.finditer(text):
        pos = m.end()
        for _ in range(2):
            gap = re.compile(r"[ \t]*[,!.]?\s*").match(text, pos)
            run = _name_run(text, gap.end())
            if not run:
                break
            add(gap.end(), run)
            pos = run[0]
    # "Vorname Nachname, <contact>" without a title.
    before_contact = re.compile(
        r"(?:^|[.!?,;:\n(])\s*((?:[^\W\d_][\w.'’\-]*[ ]){1,2}[^\W\d_][\w'’\-]*)"
        r"[\s,;:(\-–]*(?:(?i:tel|telefon|handy|mobil|e-?mail|mail)\.?:?\s*)?$")
    for contact in contacts:
        offset = max(0, contact.start - 100)
        m = before_contact.search(text[offset:contact.start])
        if m:
            start = offset + m.start(1)
            run = _name_run(text, start)
            if run and run[0] == offset + m.end(1):
                add(start, run, 2)

    # The same surname elsewhere in the ticket, including names visible in an email address.
    known = {w for _, _, words in found for w in words}
    for contact in contacts:
        if contact.type == "EMAIL":
            local = re.split(r"@|\(|\[", text[contact.start:contact.end])[0]
            known |= {w.capitalize() for w in re.split(r"[\W\d_]+", local)}
    spans = [Span(s, e, "PERSON_NAME") for s, e, _ in found]
    for word in known:
        if len(word) >= 4 and not _is_non_name(word):
            for m in re.finditer(rf"(?<![\w\-])(?<!zum ){re.escape(word)}s?(?![\w\-])", text):
                spans.append(Span(*m.span(), "PERSON_NAME"))
    return spans


def _addresses(text: str, names: list, contacts: list) -> list:
    spans = []
    closing = CLOSING.search(text)
    for m in ADDRESS.finditer(text):
        street = re.sub(r"[ ]*\d.*$", "", m.group()).split(" ")
        if street[-1].lower() in GENERIC_PLACES and len(street) == 1:
            continue
        end = m.end() + FLOOR_AFTER.match(text, m.end()).end() - m.end()
        cued = PRIVATE_CUE.search(text[max(0, m.start() - 60):m.start()])
        signed = closing and m.start() > closing.end()
        named = any(n.end <= m.start() and NAME_TO_ADDRESS.match(text[n.end:m.start()]) for n in names)
        beside_contact = any(
            (c.start >= end and re.fullmatch(r"[\s,;:]*(?:(?i:tel|telefon|handy|mobil|e-?mail)\.?:?\s*)?", text[end:c.start]))
            or (c.end <= m.start() and re.fullmatch(r"[\s,;:]*", text[c.end:m.start()]))
            for c in contacts)
        if cued or signed or named or beside_contact:
            floor = FLOOR_BEFORE.search(text[:m.start()])
            spans.append(Span(floor.start() if floor else m.start(), end, "PRIVATE_ADDRESS"))
    for m in CUED_ADDRESS.finditer(text):
        if not re.search(_MONTH, m.group(1)):
            end = FLOOR_AFTER.match(text, m.end(1)).end()
            spans.append(Span(m.start(1), end, "PRIVATE_ADDRESS"))
    return spans


# --- GDPR Art. 9 data ----------------------------------------------------------------------

HEALTH_STRONG = re.compile(
    r"\b(?:Chemotherapie|Chemo|Krebs|Krebserkrankung|Krebspatient(?:in)?|Tumor|Depression(?:en)?|Multiple[r]? Sklerose|"
    r"Diabetes|Diabetiker(?:in)?|Epilepsie|Epileptiker(?:in)?|Herzinfarkt|Schlaganfall|Parkinson|Demenz|dement|Alzheimer|HIV|"
    r"Dialyse|Asthma|Asthmatiker(?:in)?|COPD|Pflegegrad|pflegebedürftig\w*|schwerbehindert\w*|"
    r"Schwerbehindertenausweis|Schwerbehinderung|gehbehindert\w*|sehbehindert\w*|gehörlos\w*|"
    r"Psychotherapie|chronisch krank|Arthrose|Rheuma)\b", re.I)
HEALTH_WEAK = re.compile(
    r"\b(?:Rollstuhl|Rollstuhlfahrer(?:in)?|Rollator|Behinderung|behindert|blind|schwanger|Operation|operiert|Reha|"
    r"Prothese|Krücken|erkrankt|Erkrankung|Krankheit|Diagnose|krank)\b", re.I)
PERSONAL = re.compile(r"\b(?:ich|wir|mein(?:e|er|em|en|es)?|unser(?:e|er|em|en)?)\b", re.I)
OTHER_ART9 = re.compile(
    r"\b(?:(?:ich bin|als|wir sind)[ ](?:\w+[ ])?(?:Muslim(?:a|in)?|Moslem|Muslime|Jude|Jüdin|Juden|Christ(?:in|en)?|"
    r"Katholik(?:in)?|Protestant(?:in)?|schwul|lesbisch|homosexuell|bisexuell|transsexuell|trans)|"
    r"(?:ich bin|als)[ ](?:\w+[ ]){0,2}(?:Gewerkschaftsmitglied|Parteimitglied|Mitglied (?:der|in der) (?:Gewerkschaft|Partei|"
    r"ver\.di|CDU|SPD|AfD|FDP|Linken|Grünen)))\b", re.I)
_CLAUSE = re.compile(r"(?:(?! und | aber | weil | sodass )[^.!?;,\n])+")


def _special_category(text: str) -> list:
    clauses = [(m.start(), m.end(), m.group()) for m in _CLAUSE.finditer(text)]
    hits = []
    for start, end, clause in clauses:
        if HEALTH_STRONG.search(clause) or (HEALTH_WEAK.search(clause) and PERSONAL.search(clause)):
            hits.append((start, end, clause))
    if hits:  # once health data is disclosed, short follow-on clauses count too
        hits += [c for c in clauses if HEALTH_WEAK.search(c[2]) and c not in hits]
    spans = []
    for start, end, clause in hits:
        lead = len(clause) - len(clause.lstrip())
        spans.append(Span(start + lead, end - (len(clause) - len(clause.rstrip())), "HEALTH_CONTEXT"))
    spans += [Span(*m.span(), "SPECIAL_CATEGORY") for m in OTHER_ART9.finditer(text)]
    return spans


# --- Independent leftover check ------------------------------------------------------------

_RESIDUE = (
    ("EMAIL", re.compile(r"@|[\(\[{][ ]?(?:at|ät)[ ]?[\)\]}]", re.I)),
    ("DIGITS", re.compile(rf"\d(?:[\s/.(){_DASH}]{{0,3}}\d){{8,}}")),
    ("IBAN_DE", re.compile(r"\b[A-Z]{2}\d{2}[ ]?(?:\d{4}|[A-Z]{4}[ ]?\d{4})")),
)


def leftovers(redacted: str) -> tuple:
    """Deliberately broader than the redactor: any '@' or run of 9+ digits fails the check."""
    found = {s.type for s in _structured(redacted)}
    plain = _blank(LAMP_ID, _blank(re.compile(rf"\b{_DATE}"), redacted))
    found |= {name for name, pattern in _RESIDUE if pattern.search(plain)}
    return tuple(sorted(found))


# --- Public entry point --------------------------------------------------------------------


def _merge(spans: list) -> list:
    """Overlapping hits become one span under the highest-priority type, so nothing is left over."""
    merged = []
    for span in sorted(spans, key=lambda s: (s.start, -s.end)):
        if merged and span.start < merged[-1].end:
            last = merged[-1]
            kind = min(last.type, span.type, key=PII_TYPES.index)
            merged[-1] = Span(last.start, max(last.end, span.end), kind)
        else:
            merged.append(span)
    return merged


def redact(text: str) -> Redaction:
    """`text` must already be normalised."""
    structured = _structured(text)
    contacts = [s for s in structured if s.type in ("EMAIL", "PHONE_DE")]
    names = _names(text, contacts)
    special = _special_category(text)
    spans = _merge(structured + names + _addresses(text, names, contacts) + special)
    out = text
    for span in reversed(spans):
        out = f"{out[:span.start]}[REDACTED_{span.type}]{out[span.end:]}"
    return Redaction(out, tuple(s.type for s in spans), bool(special), leftovers(out))
