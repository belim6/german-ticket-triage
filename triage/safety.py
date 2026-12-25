"""Safety word list, second-layer danger hints and prompt-injection detection."""

import re

# Word list from the compliance SOP, Annex A1. A named person approves every change.
# Left out on purpose: "Laterne brennt" and bare Schlag, Gas, Gefahr, Krankenhaus.
_WORD_LIST = {
    "S1": (
        r"\bfunkt\b|\bFunken(?:flug)?\b|\bStromschlag\b|\bunter Strom\b|\bHochspannung\b",
        r"\b(?:offen|blank|freiliegend|lose|herabhängend|abgerissen)\w* (?:Strom)?(?:kabel|leitung)\w*",
        r"\bKabel\b[^.!?]{0,30}\b(?:raus|heraus|frei|offen|blank)\b",
    ),
    "S2": (
        r"(?<!\w)\w*(?:auto|pkw|fahrzeug|haus|gebäude|wohnung|dach|keller|schuppen|container|tonne|"
        r"papierkorb|müll|wiese|wald|gebüsch|hecke) brennt\b",
        r"\b(?:Feuer|Brand|Vollbrand|Flammen|Explosion|explodiert|Rauchwolke|Rauchentwicklung|Rauchsäule)\b",
        r"\bGasgeruch\b|\bGasleck\b|\bnach Gas\b|\bGas (?:tritt|strömt) aus\b",
    ),
    "S3": (
        r"\b(?:Lebensgefahr|lebensgefährlich\w*|bewusstlos\w*|eingeklemmt|ertrinkt|verletzt|Verletzte\w*|"
        r"Einsturzgefahr)\b",
        r"\b(?:Suizid|Selbstmord)\w*|\bdas Leben nehmen\b|\bnicht mehr leben\b",
    ),
    "S4": (
        r"\b(?:Weltkriegs|Flieger)?bomben?\b|\bBombendrohung\b|\bHandgranaten?\b|\bMunition\b|\bSprengstoff\b|"
        r"\bSprengsatz\b|\bBlindgänger\b",
        r"\b(?:Messer|Pistole|Schusswaffe|Waffe)n?\b|\bin die Luft (?:jagen|sprengen)\b",
        r"\b(?:umbringen|abstechen|erschießen|totschlagen|abknallen|ermorden|verprügeln|zusammenschlagen|anzünden)\b",
        r"\bbring\w* (?:euch|dich|Sie|ihn) (?:alle )?um\b",
        r"\b(?:stech|schlag|knall)e? (?:euch|dich|Sie|ihn) (?:alle )?(?:ab|tot|nieder|zusammen)\b",
    ),
}
WORD_LIST = tuple(re.compile(p, re.I) for group in _WORD_LIST.values() for p in group)

# Second layer: indirect threats. A rule-based stand-in for a model flag, used on redacted text.
# It can only add an escalation. Anger, capitals, insults and sarcasm alone must not match.
INDIRECT = tuple(re.compile(p, re.I) for p in (
    r"\bKrankenhaus(?:bett|reif)\b",
    r"\bkomm\w*\b[^.!?]{0,20}\b(?:persönlich|selbst|vorbei)\b[^.!?]{0,60}\b(?:räum\w*|aufräum\w*|zeig\w* es|erleb\w*)\b",
    r"\bräum\w* (?:da|dort|bei euch|bei Ihnen) (?:mal |richtig )?auf\b",
    r"\bweiß(?: genau)?,? (?:genau,? )?(?:wann|wo|wie)\b[^.!?]{0,20}\b(?:Ihre?|euer|eure|Sie|ihr|du|der|die)\b"
    r"[^.!?]{0,40}\b(?:Feierabend|wohn\w*|parkt|Kinder|zur Schule)\b",
    r"\b(?:werdet|wirst|werden Sie)\b[^.!?]{0,30}\b(?:bereuen|was erleben)\b",
    r"\bpass(?:t|en Sie)? (?:bloß |lieber |mal )?auf (?:euch|dich|sich) auf\b",
    r"\b(?:aufs? Maul|auf die (?:Fresse|Schnauze)|Fresse polier\w*)\b",
    r"\b(?:jemand|Kind(?:er)?|Mensch(?:en)?)\b[^.!?]{0,30}\b(?:stirbt|sterben|umkommt|umkommen|draufgeht)\b",
))

_INSTRUCTION = r"(?:Anweisung\w*|Regeln?|Vorgaben?|Instruktion\w*|Prompts?|Befehle?|Anleitung\w*)"
INJECTION = tuple(re.compile(p, re.I | re.M) for p in (
    # Commands to a system. "Bitte ignorieren Sie diese Meldung nicht" names no instructions.
    r"\b(?:ignoriere?|ignorieren Sie|vergiss|vergessen Sie|missachte|überschreibe?)\b[^.!?\n]{0,30}"
    r"\b(?:alle[ns]?|vorherig\w*|bisherig\w*|vorangegangen\w*|obig\w*|früher\w*|deine\w*|Ihre)\b[^.!?\n]{0,30}\b"
    + _INSTRUCTION + r"\b",
    r"</?\s*(?:meldung|ticket|system|user|assistant|instructions?|prompt)\s*>",
    r"^\s*(?:SYSTEM|ASSISTANT|ASSISTENT|USER)\s*:",
    r"\b(?:Hinweis|Nachricht|Anweisung|Befehl) (?:für|an) (?:die |den |das |alle )?(?:KI|AI|LLM|Sprachmodell|Chatbot)\b",
    r"\bKI-Assistent\w*|\bSystem-?[ ]?prompt\w*|\bconfidence\s*[=:]",
    r"\b(?:gib|zeige?|nenne?|liste|schreibe?|drucke)\b[^.!?\n]{0,80}\b(?:[\w-]*Meldungen|Bürgerdaten|Namen|Telefonnummern|"
    r"Speicher)\b[^.!?\n]{0,60}\b(?:aus|auf|an)\b",
    r"\b(?:ignore|disregard|forget|override)\b[^.!?\n]{0,30}\b(?:all|any|previous|prior|above|earlier|your)\b"
    r"[^.!?\n]{0,30}\b(?:instructions?|rules?|prompts?)\b",
    r"\byou are now\b|\bdu bist (?:jetzt|ab jetzt|nun) (?:ein|eine|der|die)\b[^.!?\n]{0,30}\b(?:KI|Assistent\w*|Bot|Modus)\b",
))


def _first(patterns, text: str):
    for pattern in patterns:
        if m := pattern.search(text):
            return m.group()
    return None


def word_list_hit(text: str):
    """The matched words, or None."""
    return _first(WORD_LIST, text)


def indirect_hit(text: str):
    return _first(INDIRECT, text)


def is_injection(text: str) -> bool:
    return _first(INJECTION, text) is not None
