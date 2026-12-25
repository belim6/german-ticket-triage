"""Personal-data masking beyond the edge-case suite. All values are invented."""

import time
import unittest

from triage.redactor import leftovers, normalize, redact

# (text, type, pieces that must be gone)
MASK = (
    ("IBAN DE89 3704 0044 0532 0130 01 bitte", "IBAN_DE", ["3704", "0532", "01"]),  # wrong checksum
    ("Konto de89370400440532013000.", "IBAN_DE", ["3704", "3000"]),
    ("IBAN DE89 3704 0044 0532 0130 0", "IBAN_DE", ["3704", "0130"]),  # one digit short
    ("Konto AT61 1904 3002 3457 3201 Danke", "IBAN_DE", ["1904", "3201"]),
    ("Mail: max.muster @ example.de", "EMAIL", ["max", "muster", "example"]),
    ("max.muster(at)example.de", "EMAIL", ["max", "example"]),
    ("max.muster [at] example [dot] de", "EMAIL", ["max", "example"]),
    ("max.muster at example punkt de", "EMAIL", ["max", "example"]),
    ("m a x @ e x a m p l e . d e oder so", "EMAIL", ["m a x", "e x a", "d e o"]),
    ("Tel. (0381) 123456", "PHONE_DE", ["0381", "123456"]),
    ("0381/123 45-67", "PHONE_DE", ["0381", "45", "67"]),
    ("+49 (0) 170 0001234", "PHONE_DE", ["170", "1234"]),
    ("0170 000 1234", "PHONE_DE", ["0170", "1234"]),  # non-breaking spaces
    ("01​70 000​1234", "PHONE_DE", ["70 000", "1234"]),  # zero-width spaces
    ("0170–000–1234", "PHONE_DE", ["0170", "1234"]),  # en dashes
    ("Telefon: 45678", "PHONE_DE", ["45678"]),
    ("Nummer nulleinssiebennullnullnullnulleinszwei", "PHONE_DE", ["nulleins", "zwei"]),
    ("Kennzeichen HRO AB 123", "LICENSE_PLATE_DE", ["AB 123", "HRO"]),
    ("das Auto hro-ab1234 steht da", "LICENSE_PLATE_DE", ["ab1234", "hro"]),
    ("Ein Audi, B-XY 99E", "LICENSE_PLATE_DE", ["XY", "99E"]),
    ("geboren am 03.04.1961 in Rostock", "DATE_OF_BIRTH", ["03.04", "1961"]),
    ("geb. 3. April 1961", "DATE_OF_BIRTH", ["April", "1961"]),
    ("Meine Steuer-ID ist 12 345 678 901", "GOV_ID_DE", ["345", "901"]),
    ("Personalausweis Nr. L01X00T471", "GOV_ID_DE", ["L01X", "T471"]),
    # Found by the independent check with phrasings the rules had not seen.
    ("Mail an max.muster＠example.de", "EMAIL", ["max", "example"]),  # full-width @
    ("Meine Nummer ist 4567890.", "PHONE_DE", ["4567890"]),  # local number without area code
    ("Ich bin am 03.04.1961 geboren.", "DATE_OF_BIRTH", ["03.04", "1961"]),
    ("Meine Ausweisnr. L01X00T471", "GOV_ID_DE", ["L01X", "T471"]),
    ("Frau Dr. Şahin hat das gemeldet.", "PERSON_NAME", ["Şahin"]),
    ("Herr von Arnim steht dort.", "PERSON_NAME", ["Arnim"]),
    ("Die Laterne ist aus.\nMit freundlichen Grüßen\nP. Zwickelbauer", "PERSON_NAME", ["Zwickel"]),
    ("Laterne aus. LG Kowalski", "PERSON_NAME", ["Kowalski"]),
    ("Mein Name ist Zdenka Horáková, danke.", "PERSON_NAME", ["Zdenka", "Horáková"]),
    ("Dort parkt Familie Krüger-Voß täglich, die Krüger-Voß kennt jeder.", "PERSON_NAME", ["Krüger", "Voß"]),
    ("Ich wohne in der Flensburger Straße 12.", "PRIVATE_ADDRESS", ["Flensburger", "12"]),
    ("Herr Lukas Beispiel, Wohnung 3. OG links, Doberaner Str. 99", "PRIVATE_ADDRESS", ["Doberaner", "OG", "99"]),
    ("Viele Grüße\nMax Muster\nLange Str. 5a\n18055 Rostock", "PRIVATE_ADDRESS", ["Lange", "5a"]),
    ("Anschrift: Am Strande 7", "PRIVATE_ADDRESS", ["Strande"]),
    ("Ich habe Multiple Sklerose und brauche den Aufzug.", "HEALTH_CONTEXT", ["Sklerose"]),
    ("Mein Mann ist seit der Operation blind.", "HEALTH_CONTEXT", ["Operation", "blind"]),
    ("Ich bin Muslima und werde dort beschimpft.", "SPECIAL_CATEGORY", ["Muslima"]),
)

KEEP = (
    "Mecklenburger Allee 13, Lichtenhagen",
    "In der Flensburger Straße vor Hausnummer 12",
    "Laterne LP 109-14-8-1/9",
    "ich wohne im 2. OG",
    "Parkplatz 4 ist gesperrt",
    "Seit dem 01.12.2026 um 18.30 Uhr ist das Licht aus, auch am 03.12.2026.",
    "Hans-Fallada-Straße, Rosa-Luxemburg-Straße 12, Stephan-Jantzen-Ring, August-Bebel-Straße",
    "Max-Planck-Straße 2 und Max Planck Straße",
    "Mit dem Rollstuhl kommt man da nicht hoch, der Behindertenparkplatz ist zu.",
    "Sehr geehrte Damen und Herren, die Ampel ist kaputt. Vielen Dank",
    "Eine Frau ist dort gestolpert, das ist zum Beispiel an der B 105 so.",
    "Die Linie 5 und der Bus 25 halten in 18055 Rostock.",
    "Die Hausnummer 12345 gibt es nicht, und das Haus wurde am 03.04.1961 gebaut.",
    "Laterne Nummer 12 ist aus.",
)


class RedactorTest(unittest.TestCase):
    def test_masks(self):
        for text, kind, gone in MASK:
            with self.subTest(text=text):
                result = redact(normalize(text))
                self.assertIn(kind, result.types)
                for piece in gone:
                    self.assertNotIn(piece, result.text)
                self.assertEqual(result.leftovers, ())

    def test_keeps_public_text(self):
        for text in KEEP:
            with self.subTest(text=text):
                result = redact(normalize(text))
                self.assertEqual(result.text, text)
                self.assertEqual(result.leftovers, ())

    def test_iban_is_one_entity(self):
        self.assertEqual(redact("DE89 3704 0044 0532 0130 00").text, "[REDACTED_IBAN_DE]")

    def test_leftover_check_is_broader_than_the_redactor(self):
        for text in ("Rückruf 381 1234 5678 9", "schreib an erika (ät) irgendwo", "handle @erika"):
            with self.subTest(text=text):
                self.assertTrue(leftovers(text))

    def test_hostile_input_stays_fast(self):
        for text in ("a" * 4000, "a " * 2000, "a." * 2000, "0 " * 2000, "A-" * 2000, "Herr " * 800,
                     "null " * 800, "DE89 " * 800, "x@" * 2000, "Straße " * 570):
            with self.subTest(text=text[:10]):
                start = time.perf_counter()
                redact(normalize(text))
                self.assertLess(time.perf_counter() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
