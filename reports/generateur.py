
import csv
import json
from pathlib import Path
from datetime import datetime


DOSSIER_RAPPORTS = Path(__file__).resolve().parent


def securiser_valeur_csv(valeur):
    """Protège les cellules CSV contre l'injection de formules."""

    if valeur is None:
        return ""

    valeur = str(valeur)

    # Les caractères de contrôle en début de cellule sont neutralisés.
    valeur = valeur.lstrip("\ufeff")

    if valeur.startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        return "'" + valeur

    return valeur


def generer_rapport_json(resultats, cible):
    """Génère un rapport JSON horodaté."""

    date = datetime.now().strftime("%Y%m%d_%H%M%S")
    chemin = DOSSIER_RAPPORTS / f"rapport_{date}.json"

    rapport = {
        "cible": cible,
        "date_generation": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "nombre_ports": len(resultats),
        "resultats": resultats
    }

    with open(chemin, "w", encoding="utf-8") as fichier:
        json.dump(
            rapport,
            fichier,
            indent=4,
            ensure_ascii=False
        )

    return chemin


def generer_rapport_csv(resultats, cible):
    """Génère un rapport CSV protégé contre l'injection de formules."""

    date = datetime.now().strftime("%Y%m%d_%H%M%S")
    chemin = DOSSIER_RAPPORTS / f"rapport_{date}.csv"

    champs = [
        "cible",
        "ip",
        "port",
        "etat",
        "service",
        "version",
        "banniere",
        "date"
    ]

    with open(
        chemin,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as fichier:

        writer = csv.DictWriter(
            fichier,
            fieldnames=champs,
            extrasaction="ignore"
        )

        writer.writeheader()

        for resultat in resultats:
            ligne = {
                "cible": cible,
                **resultat
            }

            writer.writerow({
                champ: securiser_valeur_csv(ligne.get(champ))
                for champ in champs
            })

    return chemin
