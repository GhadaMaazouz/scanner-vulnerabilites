import argparse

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


def main():
    args = lire_arguments()

    initialiser_base()

    if args.historique:
        afficher_historique(args.cible)
        return 0

    print(f"Scan de la cible : {args.cible}\n")

    try:
        resultats = scanner(args.cible, args.ports)

    except ValueError as erreur:
        print(f"Erreur : {erreur}")
        return 1

    except OSError as erreur:
        print(f"Erreur réseau : {erreur}")
        return 1

    afficher_resultats(resultats)

    try:
        enregistrer_scan(resultats)
        print("\n[+] Résultats enregistrés dans SQLite.")

    except Exception as erreur:
        print(f"\n[!] Erreur d'enregistrement SQLite : {erreur}")
        return 1

    if args.cve:
        afficher_cve(resultats)

    try:
        generer_rapports(resultats, args.cible, args)

    except OSError as erreur:
        print(f"\n[!] Erreur de génération du rapport : {erreur}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
