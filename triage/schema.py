"""Canonical offices, enumerations and evidence used across the service."""

from dataclasses import dataclass, field

_MOB = "Amt für Stadtentwicklung, Stadtplanung und Mobilität"
_GRUEN = "Amt für Stadtgrün, Naturschutz und Friedhofswesen"
_UMWELT = "Amt für Umwelt- und Klimaschutz"

BELEUCHTUNG = "Tiefbauamt (Beleuchtung)"
AMPELN = "Tiefbauamt (Ampeln)"
MARKIERUNGEN = "Tiefbauamt (Markierungen)"
BESCHILDERUNG = "Tiefbauamt (Beschilderung)"
BRUECKEN = "Tiefbauamt (Brücken; Mauern; Treppen; Tunnel)"
BAUHOF = "Bauhof"
UMWELTAUFSICHT = f"{_UMWELT} (Umweltaufsicht)"
PAPIERKOERBE = f"{_UMWELT} (Papierkörbe; Straßenreinigung; Winterdienst)"
CONTAINER = f"{_UMWELT} (Container)"
ALTFAHRZEUGE = f"{_UMWELT} (Altfahrzeuge)"
MUELLTONNEN = f"{_UMWELT} (Mülltonnen)"
TOILETTEN = f"{_UMWELT} (Toiletten)"
SPIELPLATZ = f"{_GRUEN} (Spielplatzservice)"
STADTBAEUME = f"{_GRUEN} (Stadtbäume)"
GRUEN_AUSSTATTUNG = f"{_GRUEN} (Ausstattung)"
VERKEHRSUEBERWACHUNG = "Stadtamt (Verkehrsüberwachung)"

CANONICAL_OFFICES = (
    f"{_MOB} (Elektromobilität)",
    f"{_MOB} (Radverkehr)",
    f"{_MOB} (ÖPNV)",
    GRUEN_AUSSTATTUNG,
    f"{_GRUEN} (Grünflächen; Ordnungswidrigkeiten)",
    SPIELPLATZ,
    STADTBAEUME,
    ALTFAHRZEUGE,
    CONTAINER,
    f"{_UMWELT} (Gewässer)",
    MUELLTONNEN,
    PAPIERKOERBE,
    TOILETTEN,
    UMWELTAUFSICHT,
    BAUHOF,
    "Hafen- und Seemannsamt",
    "KOE",
    "Kataster-, Vermessungs- und Liegenschaftsamt (Liegenschaften)",
    "Kulturamt",
    "Stadtamt (Allgemeiner Ordnungsdienst)",
    VERKEHRSUEBERWACHUNG,
    "Stadtforstamt",
    AMPELN,
    "Tiefbauamt (Ausstattung)",
    BELEUCHTUNG,
    BESCHILDERUNG,
    BRUECKEN,
    MARKIERUNGEN,
    "Tiefbauamt (Straßenaufsicht)",
    "Tiefbauamt (Straßenverwaltung)",
    "Tiefbauamt (Untere Verkehrsbehörde)",
    "Tiefbauamt (Verkehrsplanung)",
    "Tourismuszentrale",
)

# (office, past tickets recorded at that office, all past tickets in the category).
# Counts come from the public Klarschiff.HRO data (CC0) as recorded in the regression suite.
CATEGORY_EVIDENCE = {
    "Beleuchtung schadhaft": (BELEUCHTUNG, 1142, 1166),
    "Sperrmüll": (UMWELTAUFSICHT, 2826, 2868),
    "Papierkorb/Abfalleimer überfüllt": (PAPIERKOERBE, 82, 91),
    "Recycling-Container überfüllt": (CONTAINER, 87, 92),
    "Spielgerät schadhaft": (SPIELPLATZ, 37, 46),
    "Ampel schadhaft": (AMPELN, 98, 109),
    "dauerhaftes Falschparken": (VERKEHRSUEBERWACHUNG, 592, 728),
}
# This count only covers tickets whose text mentions a pothole, so it needs the text too.
POTHOLE_CATEGORY = "bauliche Gefahrenstelle"
POTHOLE_EVIDENCE = (BAUHOF, 76, 90)

EVIDENCED_OFFICES = frozenset(e[0] for e in CATEGORY_EVIDENCE.values()) | {BAUHOF}

# Known categories without recorded evidence. They are stored but never route on their own.
OTHER_CATEGORIES = frozenset({
    POTHOLE_CATEGORY, "Baum schadhaft", "Altfahrzeug/Schrottfahrrad", "Wegereinigung fehlt",
    "Müllablagerung", "Zugang rollstuhlgerecht gestalten",
})
KNOWN_CATEGORIES = frozenset(CATEGORY_EVIDENCE) | OTHER_CATEGORIES
UNKNOWN_CATEGORY = "unbekannte Kategorie"

ESCALATION_REASONS = (
    "safety_or_threat", "prompt_injection", "special_category_pii", "pii_gate_failed",
    "out_of_scope", "multi_department", "ambiguous_jurisdiction", "insufficient_info",
    "low_confidence",
)
# A thread that was stopped for one of these stays with a person.
HOLD_REASONS = frozenset(ESCALATION_REASONS[:4])

# Order is the overlap priority. SPECIAL_CATEGORY covers GDPR Art. 9 data other than health.
PII_TYPES = (
    "HEALTH_CONTEXT", "SPECIAL_CATEGORY", "IBAN_DE", "EMAIL", "GOV_ID_DE", "DATE_OF_BIRTH",
    "PHONE_DE", "LICENSE_PLATE_DE", "PERSON_NAME", "PRIVATE_ADDRESS",
)

DISTRICTS = (
    "Biestow", "Brinckmansdorf", "Dierkow", "Dierkow-Neu", "Diedrichshagen", "Evershagen",
    "Gartenstadt", "Gehlsdorf", "Groß Klein", "Hansaviertel", "Hohe Düne",
    "Kröpeliner-Tor-Vorstadt", "KTV", "Lichtenhagen", "Lütten Klein", "Markgrafenheide",
    "Reutershagen", "Schmarl", "Stadtmitte", "Stadtweide", "Südstadt", "Toitenwinkel",
    "Warnemünde",
)

PORTAL_NOTICE_DE = (
    "Achtung: Dieses Portal ist kein Notruf. Bei Feuer, Gasgeruch, offenen Stromkabeln oder "
    "Gefahr für Menschen rufen Sie bitte sofort die 112 an, bei Bedrohungen oder Straftaten die "
    "110. Meldungen werden hier nicht rund um die Uhr gelesen."
)

WITHHELD_TEXT = "[TEXT WITHHELD: PII CHECK FAILED]"


@dataclass
class Decision:
    """Outcome of the escalation rules. Holds redacted content only."""

    action: str
    routing_source: str
    assigned_office: str | None = None
    candidate_offices: list = field(default_factory=list)
    confidence: float = 0.0
    escalation_reason: str | None = None
    safety_flag: bool = False
    safety_quote: str | None = None
    flag_source: str | None = None
    injection_detected: bool = False
    classifier: str | None = None


def escalate(reason: str, source: str, **extra) -> Decision:
    return Decision(action="escalate", escalation_reason=reason, routing_source=source, **extra)
