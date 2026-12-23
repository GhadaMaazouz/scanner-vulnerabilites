import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.limite import verifier_frequence, MAX_PORTS_DISTANT


class TestLimitationFrequence(unittest.TestCase):

    def setUp(self):
        self.dossier = tempfile.TemporaryDirectory()
        self.fichier = Path(self.dossier.name) / "dernier_scan.json"

    def tearDown(self):
        self.dossier.cleanup()

    def test_premier_scan_distant_autorise(self):
        with patch("scanner.limite.time.time", return_value=1000):
            verifier_frequence("192.0.2.10", 10, self.fichier)

        historique = json.loads(self.fichier.read_text())
        self.assertEqual(historique["192.0.2.10"], 1000)

    def test_deuxieme_scan_trop_rapide_bloque(self):
        with patch("scanner.limite.time.time", return_value=1000):
            verifier_frequence("192.0.2.10", 10, self.fichier)

        with patch("scanner.limite.time.time", return_value=1020):
            with self.assertRaises(ValueError):
                verifier_frequence("192.0.2.10", 10, self.fichier)

    def test_scan_apres_delai_autorise(self):
        with patch("scanner.limite.time.time", return_value=1000):
            verifier_frequence("192.0.2.10", 10, self.fichier)

        with patch("scanner.limite.time.time", return_value=1061):
            verifier_frequence("192.0.2.10", 10, self.fichier)

    def test_nombre_ports_distants_depasse(self):
        with self.assertRaises(ValueError):
            verifier_frequence(
                "192.0.2.10",
                MAX_PORTS_DISTANT + 1,
                self.fichier
            )

    def test_scan_local_non_limite(self):
        verifier_frequence("127.0.0.1", 100, self.fichier)
        self.assertFalse(self.fichier.exists())

    def test_adresse_ipv6_locale_non_limitee(self):
        verifier_frequence("::1", 100, self.fichier)
        self.assertFalse(self.fichier.exists())

    def test_json_corrompu_refuse_scan(self):
        self.fichier.write_text("{json invalide", encoding="utf-8")

        with self.assertRaises(RuntimeError):
            verifier_frequence("192.0.2.10", 10, self.fichier)

    def test_nombre_ports_invalide(self):
        for nombre in (0, -1, True):
            with self.subTest(nombre=nombre):
                with self.assertRaises(ValueError):
                    verifier_frequence(
                        "192.0.2.10",
                        nombre,
                        self.fichier
                    )

    def test_horodatage_invalide(self):
        self.fichier.write_text(
            json.dumps({"192.0.2.10": "invalide"}),
            encoding="utf-8"
        )

        with self.assertRaises(RuntimeError):
            verifier_frequence("192.0.2.10", 10, self.fichier)


if __name__ == "__main__":
    unittest.main()