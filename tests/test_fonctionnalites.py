import csv
import json
import sqlite3
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from database.db import initialiser_base, enregistrer_scan
from monitoring.comparaison import comparer_scans
from reports.generateur import generer_rapport_json, generer_rapport_csv


class TestBaseDeDonnees(unittest.TestCase):

    def setUp(self):
        self.temporaire = tempfile.TemporaryDirectory()
        self.chemin_db = Path(self.temporaire.name) / "test.db"
        self.patch_db = patch("database.db.DB_PATH", self.chemin_db)
        self.patch_db.start()

    def tearDown(self):
        self.patch_db.stop()
        self.temporaire.cleanup()

    def test_initialisation_base(self):
        initialiser_base()

        connexion = sqlite3.connect(self.chemin_db)
        try:
            resultat = connexion.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='scans'"
            ).fetchone()
        finally:
            connexion.close()

        self.assertIsNotNone(resultat)

    def test_enregistrement_scan(self):
        initialiser_base()

        resultats = [{
            "cible": "127.0.0.1",
            "ip": "127.0.0.1",
            "port": 80,
            "etat": "ouvert",
            "service": "Apache",
            "version": "2.4",
            "banniere": "Server: Apache/2.4",
            "date": "2026-12-23T16:00:00+01:00"
        }]

        enregistrer_scan(resultats)

        connexion = sqlite3.connect(self.chemin_db)
        try:
            ligne = connexion.execute(
                "SELECT cible, port, etat, service FROM scans"
            ).fetchone()
        finally:
            connexion.close()

        self.assertEqual(ligne, ("127.0.0.1", 80, "ouvert", "Apache"))


class TestGenerateurRapports(unittest.TestCase):

    def setUp(self):
        self.temporaire = tempfile.TemporaryDirectory()
        self.dossier = Path(self.temporaire.name)

        self.resultats = [{
            "cible": "127.0.0.1",
            "ip": "127.0.0.1",
            "port": 80,
            "etat": "ferme",
            "service": None,
            "version": None,
            "banniere": None,
            "date": "2026-12-23T16:00:00+01:00"
        }]

        self.patch_dossier = patch(
            "reports.generateur.DOSSIER_RAPPORTS",
            self.dossier
        )
        self.patch_dossier.start()

    def tearDown(self):
        self.patch_dossier.stop()
        self.temporaire.cleanup()

    def test_generation_json(self):
        chemin = generer_rapport_json(
            self.resultats,
            "127.0.0.1"
        )

        with open(chemin, encoding="utf-8") as fichier:
            rapport = json.load(fichier)

        self.assertEqual(rapport["cible"], "127.0.0.1")
        self.assertEqual(rapport["nombre_ports"], 1)
        self.assertEqual(rapport["resultats"][0]["port"], 80)

    def test_generation_csv(self):
        chemin = generer_rapport_csv(
            self.resultats,
            "127.0.0.1"
        )

        with open(chemin, encoding="utf-8-sig", newline="") as fichier:
            lignes = list(csv.DictReader(fichier))

        self.assertEqual(len(lignes), 1)
        self.assertEqual(lignes[0]["cible"], "127.0.0.1")
        self.assertEqual(lignes[0]["port"], "80")
        self.assertEqual(lignes[0]["etat"], "ferme")

    def test_protection_injection_formule_csv(self):
        from reports.generateur import securiser_valeur_csv

        self.assertEqual(
            securiser_valeur_csv("=1+1"),
            "'=1+1"
        )

        self.assertEqual(
            securiser_valeur_csv("+SUM(A1:A2)"),
            "'+SUM(A1:A2)"
        )

        self.assertEqual(
            securiser_valeur_csv("@SUM(A1)"),
            "'@SUM(A1)"
        )

        self.assertEqual(
            securiser_valeur_csv("-1+2"),
            "'-1+2"
        )

    def test_valeur_csv_normale_non_modifiee(self):
        from reports.generateur import securiser_valeur_csv

        self.assertEqual(
            securiser_valeur_csv("OpenSSH 9.6"),
            "OpenSSH 9.6"
        )

    def test_valeur_csv_none(self):
        from reports.generateur import securiser_valeur_csv

        self.assertEqual(
            securiser_valeur_csv(None),
            ""
        )

class TestComparaisonHistorique(unittest.TestCase):

    def test_detection_changement_port(self):
        ancien = [{
            "port": 80,
            "etat": "ferme",
            "service": None,
            "version": None
        }]

        recent = [{
            "port": 80,
            "etat": "ouvert",
            "service": "Apache",
            "version": "2.4"
        }]

        resultat = comparer_scans(ancien, recent)

        self.assertEqual(resultat["ports_ouverts"], [80])
        self.assertEqual(resultat["ports_fermes"], [])
        self.assertEqual(resultat["changements"], [])

    def test_detection_changement_version(self):
        ancien = [{
            "port": 22,
            "etat": "ouvert",
            "service": "OpenSSH",
            "version": "9.5"
        }]

        recent = [{
            "port": 22,
            "etat": "ouvert",
            "service": "OpenSSH",
            "version": "9.6"
        }]

        resultat = comparer_scans(ancien, recent)

        self.assertEqual(len(resultat["changements"]), 1)
        self.assertEqual(
            resultat["changements"][0]["nouvelle_version"],
            "9.6"
        )


if __name__ == "__main__":
    unittest.main()
