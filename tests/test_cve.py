
import unittest
from unittest.mock import patch

from vulnerability.cve_matcher import (
    normaliser_version,
    comparer_versions,
    verifier_plage_version,
    rechercher_vulnerabilites,
)


class TestCVE(unittest.TestCase):

    def test_normaliser_version(self):
        self.assertEqual(
            normaliser_version("OpenSSH_9.6"),
            "9.6"
        )

    def test_comparer_versions_egales(self):
        self.assertEqual(
            comparer_versions("9.6", "9.6"),
            0
        )

    def test_comparer_versions_superieure(self):
        self.assertEqual(
            comparer_versions("9.7", "9.6"),
            1
        )

    def test_comparer_versions_inferieure(self):
        self.assertEqual(
            comparer_versions("9.5", "9.6"),
            -1
        )

    def test_version_dans_plage(self):
        critere = {
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "vulnerable": True,
            "versionStartIncluding": "9.0",
            "versionEndExcluding": "9.7",
        }

        self.assertTrue(
            verifier_plage_version("OpenSSH_9.6", critere)
        )

    def test_version_hors_plage(self):
        critere = {
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "vulnerable": True,
            "versionStartIncluding": "9.0",
            "versionEndExcluding": "9.7",
        }

        self.assertFalse(
            verifier_plage_version("OpenSSH_9.7", critere)
        )

    def test_critere_non_vulnerable(self):
        critere = {
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "vulnerable": False,
            "versionStartIncluding": "9.0",
            "versionEndExcluding": "9.7",
        }

        self.assertFalse(
            verifier_plage_version("OpenSSH_9.6", critere)
        )

    @patch("vulnerability.cve_matcher.rechercher_cve")
    def test_recherche_vulnerabilites(self, mock_rechercher):
        mock_rechercher.return_value = [{
            "id": "CVE-2024-0001",
            "score_cvss": 8.0,
            "criteres_cpe": [{
                "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                "vulnerable": True,
                "versionStartIncluding": "9.0",
                "versionEndExcluding": "10.0",
            }],
            "arbre_cpe": [],
        }]

        resultat = rechercher_vulnerabilites(
            "openssh",
            "OpenSSH_9.6"
        )

        self.assertEqual(len(resultat), 1)
        self.assertEqual(
            resultat[0]["correspondance_version"],
            "POTENTIELLEMENT_AFFECTEE"
        )
        self.assertEqual(resultat[0]["gravite"], "HIGH")

    def test_comparer_versions_avec_suffixe_p(self):
        self.assertEqual(
            comparer_versions("9.6p1", "9.6"),
            1
        )

        self.assertEqual(
            comparer_versions("9.6p1", "9.6p2"),
            -1
        )

        self.assertEqual(
            comparer_versions("9.6p2", "9.6p2"),
            0
        )

    def test_arbre_cpe_complexe_indetermine(self):
        cve = {
            "id": "CVE-TEST-001",
            "score_cvss": 7.5,
            "criteres_cpe": [],
            "arbre_cpe": [{
                "operator": "AND",
                "negate": False,
                "cpeMatch": [],
                "children": [],
            }],
        }

        with patch(
            "vulnerability.cve_matcher.rechercher_cve",
            return_value=[cve]
        ):
            resultat = rechercher_vulnerabilites(
                "openssh",
                "OpenSSH_9.6"
            )

        self.assertEqual(
            resultat[0]["correspondance_version"],
            "INDETERMINEE"
        )


if __name__ == "__main__":
    unittest.main()
