import csv
import json
from pathlib import Path
from datetime import datetime


DOSSIER_RAPPORTS = Path(__file__).resolve().parent


def generer_rapport_json(resultats, cible):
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
        json.dump(rapport, fichier, indent=4, ensure_ascii=False)

    return chemin


def generer_rapport_csv(resultats, cible):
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

    with open(chemin, "w", newline="", encoding="utf-8-sig") as fichier:
        writer = csv.DictWriter(fichier, fieldnames=champs)
        writer.writeheader()

        for resultat in resultats:
            ligne = {
                "cible": cible,
                **resultat
            }
            writer.writerow({
                champ: ligne.get(champ)
                for champ in champs
            })

    return chemin
