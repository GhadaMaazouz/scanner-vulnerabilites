import unittest
from unittest.mock import patch

from vulnerability.cve_matcher import (
    normaliser_version,
    comparer_versions,
    verifier_plage_version,
    evaluer_arbre_cpe,
    rechercher_vulnerabilites,
)

from vulnerability.nvd_client import extraire_arbre_cpe


def critere_openssh(debut="9.0", fin="10.0", vulnerable=True):
    return {
        "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        "vulnerable": vulnerable,
        "versionStartIncluding": debut,
        "versionEndExcluding": fin,
    }


class TestCVE(unittest.TestCase):

    def test_normaliser_version(self):
        self.assertEqual(
            normaliser_version("OpenSSH_9.6"),
            "9.6"
        )

    def test_comparer_versions_egales(self):
        self.assertEqual(comparer_versions("9.6", "9.6"), 0)

    def test_comparer_versions_superieure(self):
        self.assertEqual(comparer_versions("9.7", "9.6"), 1)

    def test_comparer_versions_inferieure(self):
        self.assertEqual(comparer_versions("9.5", "9.6"), -1)

    def test_version_dans_plage(self):
        self.assertTrue(
            verifier_plage_version(
                "OpenSSH_9.6",
                critere_openssh()
            )
        )

    def test_version_hors_plage(self):
        self.assertFalse(
            verifier_plage_version(
                "OpenSSH_10.0",
                critere_openssh()
            )
        )

    def test_critere_non_vulnerable(self):
        self.assertFalse(
            verifier_plage_version(
                "OpenSSH_9.6",
                critere_openssh(vulnerable=False)
            )
        )

    def test_comparer_versions_avec_suffixe_p(self):
        self.assertEqual(comparer_versions("9.6p1", "9.6"), 1)
        self.assertEqual(comparer_versions("9.6p1", "9.6p2"), -1)
        self.assertEqual(comparer_versions("9.6p2", "9.6p2"), 0)

    def test_arbre_cpe_and_vrai(self):
        arbre = {
            "operator": "AND",
            "negate": False,
            "cpeMatch": [
                critere_openssh("9.0", "10.0"),
                critere_openssh("9.5", "9.8"),
            ],
            "children": [],
        }

        self.assertIs(
            evaluer_arbre_cpe(arbre, "openssh", "OpenSSH_9.6"),
            True
        )

    def test_arbre_cpe_and_faux(self):
        arbre = {
            "operator": "AND",
            "negate": False,
            "cpeMatch": [
                critere_openssh("9.0", "10.0"),
                critere_openssh("9.7", "10.0"),
            ],
            "children": [],
        }

        self.assertIs(
            evaluer_arbre_cpe(arbre, "openssh", "OpenSSH_9.6"),
            False
        )

    def test_arbre_cpe_or_vrai(self):
        arbre = {
            "operator": "OR",
            "negate": False,
            "cpeMatch": [
                critere_openssh("9.0", "9.5"),
                critere_openssh("9.5", "10.0"),
            ],
            "children": [],
        }

        self.assertIs(
            evaluer_arbre_cpe(arbre, "openssh", "OpenSSH_9.6"),
            True
        )

    def test_arbre_cpe_negate(self):
        arbre = {
            "operator": "OR",
            "negate": True,
            "cpeMatch": [
                critere_openssh("9.0", "10.0"),
            ],
            "children": [],
        }

        self.assertIs(
            evaluer_arbre_cpe(arbre, "openssh", "OpenSSH_9.6"),
            False
        )

    def test_arbre_cpe_indetermine(self):
        arbre = {
            "operator": "AND",
            "negate": False,
            "cpeMatch": [],
            "children": [],
        }

        self.assertIsNone(
            evaluer_arbre_cpe(arbre, "openssh", "OpenSSH_9.6")
        )

    def test_arbre_cpe_enfant_recursif(self):
        arbre = {
            "operator": "AND",
            "negate": False,
            "cpeMatch": [
                critere_openssh("9.0", "10.0"),
            ],
            "children": [
                {
                    "operator": "OR",
                    "negate": False,
                    "cpeMatch": [
                        critere_openssh("9.5", "9.8"),
                    ],
                    "children": [],
                }
            ],
        }

        self.assertIs(
            evaluer_arbre_cpe(arbre, "openssh", "OpenSSH_9.6"),
            True
        )

    def test_configuration_nvd_conserve_operateur(self):
        configurations = [{
            "operator": "AND",
            "negate": True,
            "nodes": [{
                "operator": "OR",
                "negate": False,
                "cpeMatch": [critere_openssh()],
                "children": [],
            }],
        }]

        arbre = extraire_arbre_cpe(configurations)

        self.assertEqual(arbre[0]["operator"], "AND")
        self.assertTrue(arbre[0]["negate"])
        self.assertEqual(
            arbre[0]["children"][0]["operator"],
            "OR"
        )

    @patch("vulnerability.cve_matcher.rechercher_cve")
    def test_recherche_vulnerabilites(self, mock_rechercher):
        mock_rechercher.return_value = [{
            "id": "CVE-2024-0001",
            "score_cvss": 8.0,
            "criteres_cpe": [critere_openssh()],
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

    @patch("vulnerability.cve_matcher.rechercher_cve")
    def test_recherche_arbre_cpe_correspondant(self, mock_rechercher):
        mock_rechercher.return_value = [{
            "id": "CVE-TEST-002",
            "score_cvss": 7.5,
            "criteres_cpe": [critere_openssh()],
            "arbre_cpe": [{
                "operator": "AND",
                "negate": False,
                "cpeMatch": [critere_openssh()],
                "children": [],
            }],
        }]

        resultat = rechercher_vulnerabilites(
            "openssh",
            "OpenSSH_9.6"
        )

        self.assertEqual(
            resultat[0]["correspondance_version"],
            "POTENTIELLEMENT_AFFECTEE"
        )

    @patch("vulnerability.cve_matcher.rechercher_cve")
    def test_arbre_cpe_complexe_indetermine(self, mock_rechercher):
        mock_rechercher.return_value = [{
            "id": "CVE-TEST-001",
            "score_cvss": 7.5,
            "criteres_cpe": [],
            "arbre_cpe": [{
                "operator": "AND",
                "negate": False,
                "cpeMatch": [],
                "children": [],
            }],
        }]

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