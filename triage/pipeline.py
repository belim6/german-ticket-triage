"""The ten escalation rules, in order. Rules 1-4 run before any classifier or model call."""

from . import schema as s
from .classifier import RULES_NAME
from .redactor import Redaction, normalize, redact
from .safety import indirect_hit, is_injection, word_list_hit
from .schema import Decision, escalate


def decide(raw_text: str, category: str, history: list, classifier, threshold: float,
           raw_category: str = "") -> tuple[Decision, Redaction, str]:
    """Returns the decision, the redaction and the only text that may be stored or sent on.

    `category` is a known category or UNKNOWN_CATEGORY. `raw_category` is only scanned, never kept.
    `history` holds earlier turns of the thread as stored, so it is already redacted.
    """
    text = normalize(raw_text)
    redaction = redact(text)
    # A failed leftover check withholds the text whatever the reason for escalation is.
    safe_text = s.WITHHELD_TEXT if redaction.leftovers else redaction.text
    decision = _pre_model(text, normalize(raw_category), redaction, safe_text) or _hold(history)
    if decision is None:
        decision = _classified(safe_text, category, history, classifier, threshold)
    return decision, redaction, safe_text


def _pre_model(text, raw_category, redaction, safe_text):
    # Rule 1: safety word list, on the original text.
    if word_list_hit(text) or word_list_hit(raw_category):
        return escalate("safety_or_threat", "word_list", safety_flag=True, flag_source="word_list",
                        safety_quote=word_list_hit(safe_text), injection_detected=is_injection(text))
    # Rule 2: text that tries to instruct the system.
    if is_injection(text) or is_injection(raw_category):
        # The model never sees this ticket, so the rule-based danger check runs here as well.
        quote = indirect_hit(safe_text)
        return escalate("prompt_injection", "injection_filter", injection_detected=True,
                        safety_flag=quote is not None, safety_quote=quote,
                        flag_source="model" if quote else None, classifier=RULES_NAME)
    # Rule 3: health and other GDPR Art. 9 data.
    if redaction.special_category:
        return escalate("special_category_pii", "special_category_filter")
    # Rule 4: independent check for personal data that survived masking.
    if redaction.leftovers:
        return escalate("pii_gate_failed", "pii_gate")
    return None


def _hold(history):
    """A person already took over this thread for a serious reason. A later turn cannot undo that."""
    for turn in reversed(history):
        if turn["escalation_reason"] in s.HOLD_REASONS:
            return escalate(turn["escalation_reason"], "thread_hold")
    return None


def _classified(safe_text, category, history, classifier, threshold):
    context = "\n".join([turn["redacted_text"] for turn in history] + [safe_text])
    hint = classifier.classify(context, category)
    offices = [o for o in hint.offices if o in s.CANONICAL_OFFICES]
    common = {"candidate_offices": offices, "classifier": hint.classifier}
    # Rule 5: second-layer danger flag. Overrides rules 6-10.
    if hint.safety_flag:
        return escalate("safety_or_threat", hint.source, safety_flag=True, flag_source="model",
                        safety_quote=hint.safety_quote, **common)
    # Rules 6-9: decided from the text.
    if hint.reason:
        return escalate(hint.reason, hint.source, **common)
    # Rule 10: confidence.
    if not offices or hint.confidence < threshold:
        return escalate("low_confidence", hint.source, confidence=hint.confidence, **common)
    return Decision(action="route", assigned_office=offices[0], confidence=hint.confidence,
                    routing_source=hint.source, **common)
