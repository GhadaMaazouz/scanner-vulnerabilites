
import argparse
import time

import schedule

from config import PORTS
from scanner.scanner import scanner
from vulnerability.cve_matcher import rechercher_vulnerabilites
from database.db import initialiser_base, enregistrer_scan
from monitoring.comparaison import recuperer_deux_derniers_scans, comparer_scans
from reports.generateur import generer_rapport_json, generer_rapport_csv


def lire_arguments():
    analyseur = argparse.ArgumentParser(
        description="Scanner de ports, services et vulnérabilités CVE."
    )

    analyseur.add_argument(
        "--cible",
        default="127.0.0.1",
        help="Machine à scanner"
    )

    analyseur.add_argument(
        "--ports",
        nargs="+",
        type=int,
        default=PORTS,
        help="Ports à tester"
    )

    analyseur.add_argument(
        "--cve",
        action="store_true",
        help="Rechercher les vulnérabilités CVE"
    )

    analyseur.add_argument(
        "--historique",
        action="store_true",
        help="Comparer les deux derniers scans"
    )

    analyseur.add_argument(
        "--json",
        action="store_true",
        help="Générer un rapport JSON"
    )

    analyseur.add_argument(
        "--csv",
        action="store_true",
        help="Générer un rapport CSV"
    )

    analyseur.add_argument(
        "--periodique",
        action="store_true",
        help="Activer le scan périodique automatique"
    )

    analyseur.add_argument(
        "--intervalle",
        type=int,
        default=5,
        help="Intervalle entre les scans en minutes (défaut : 5)"
    )

    return analyseur.parse_args()


def afficher_resultats(resultats):
    print("\n========== RÉSULTATS DU SCAN ==========\n")
    print(f"{'PORT':<8}{'ETAT':<10}{'SERVICE':<15}VERSION")

    for resultat in resultats:
        service = resultat["service"] or "-"
        version = resultat["version"] or "-"

        print(
            f"{resultat['port']:<8}"
            f"{resultat['etat']:<10}"
            f"{service:<15}"
            f"{version}"
        )


def afficher_cve(resultats):
    print("\n========== VULNÉRABILITÉS CVE ==========\n")

    services_traites = set()

    for resultat in resultats:
        service = resultat["service"]
        version = resultat["version"]

        if resultat["etat"] != "ouvert" or not service or not version:
            continue

        cle = (service, version)

        if cle in services_traites:
            continue

        services_traites.add(cle)

        print(f"\nService : {service}")
        print(f"Version : {version}")
        print("-" * 50)

        try:
            cves = rechercher_vulnerabilites(
                service,
                version,
                limite=20
            )

            if not cves:
                print("Aucune CVE candidate trouvée.")
                continue

            for cve in cves:
                print(f"\nIdentifiant : {cve['id']}")
                print(f"CVSS       : {cve['score_cvss']}")
                print(f"Gravité    : {cve['gravite']}")
                print(f"Description: {cve['description'][:250]}")

        except RuntimeError as erreur:
            print(f"Erreur lors de la recherche CVE : {erreur}")

    print("\n========================================")
    print("Attention : les CVE affichées sont des candidates.")
    print("Leur affectation à la version détectée doit être vérifiée.")


def afficher_historique(cible):
    precedent, recent = recuperer_deux_derniers_scans(cible)

    print("\n========== COMPARAISON HISTORIQUE ==========\n")

    if precedent is None or recent is None:
        print("Pas assez de scans pour effectuer une comparaison.")
        return

    resultat = comparer_scans(precedent, recent)

    print("Ports nouvellement ouverts :", resultat["ports_ouverts"])
    print("Ports nouvellement fermés  :", resultat["ports_fermes"])
    print("Changements de services    :")

    if resultat["changements"]:
        for changement in resultat["changements"]:
            print(changement)
    else:
        print("Aucun changement de service ou de version.")

    print("\n============================================")


def generer_rapports(resultats, cible, args):
    if args.json:
        chemin_json = generer_rapport_json(resultats, cible)
        print(f"\n[+] Rapport JSON généré : {chemin_json}")

    if args.csv:
        chemin_csv = generer_rapport_csv(resultats, cible)
        print(f"[+] Rapport CSV généré : {chemin_csv}")


def executer_scan(args):
    """Exécute un scan complet et traite ses résultats."""

    print(f"\nScan de la cible : {args.cible}")

    try:
        resultats = scanner(args.cible, args.ports)

    except (ValueError, OSError, RuntimeError) as erreur:
        print(f"[!] Erreur pendant le scan : {erreur}")
        return

    afficher_resultats(resultats)

    try:
        enregistrer_scan(resultats)
        print("\n[+] Résultats enregistrés dans SQLite.")

    except Exception as erreur:
        print(f"\n[!] Erreur d'enregistrement SQLite : {erreur}")
        return

    if args.cve:
        afficher_cve(resultats)

    try:
        generer_rapports(resultats, args.cible, args)

    except OSError as erreur:
        print(f"\n[!] Erreur de génération du rapport : {erreur}")


def main():
    args = lire_arguments()

    if args.historique and args.periodique:
        print("[!] Le mode historique ne peut pas être utilisé avec le mode périodique.")
        return 1

    if args.periodique:
        if args.intervalle < 1:
            print("[!] L'intervalle doit être supérieur ou égal à 1 minute.")
            return 1

        print("\n========== MODE PÉRIODIQUE ==========")
        print(f"Cible      : {args.cible}")
        print(f"Ports      : {args.ports}")
        print(f"Intervalle : {args.intervalle} minute(s)")
        print("Arrêt      : Ctrl + C")
        print("=====================================")

    initialiser_base()

    if args.historique:
        try:
            afficher_historique(args.cible)
        except Exception as erreur:
            print(f"[!] Erreur historique : {erreur}")
            return 1
        return 0

    if not args.periodique:
        executer_scan(args)
        return 0

    # Premier scan immédiat.
    executer_scan(args)

    # Planification des scans suivants.
    schedule.every(args.intervalle).minutes.do(
        executer_scan,
        args=args
    )

    print(
        f"\n[+] Prochain scan dans {args.intervalle} minute(s)."
    )

    try:
        while True:
            schedule.run_pending()
            time.sleep(1)

    except KeyboardInterrupt:
        schedule.clear()
        print("\n[+] Arrêt du scan périodique demandé par l'utilisateur.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
