
import ipaddress
import json
import math
import os
import tempfile
import time
from pathlib import Path

from filelock import FileLock, Timeout

DELAI_MIN = 60
MAX_PORTS_DISTANT = 20
FICHIER = Path(".dernier_scan.json")
DELAI_VERROU = 10


def verifier_frequence(ip, nombre_ports, fichier=FICHIER):
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError as erreur:
        raise ValueError("Adresse IP invalide.") from erreur

    if adresse.is_loopback:
        return

    if (
        not isinstance(nombre_ports, int)
        or isinstance(nombre_ports, bool)
        or not 1 <= nombre_ports <= MAX_PORTS_DISTANT
    ):
        raise ValueError(
            f"Le nombre de ports doit être compris entre 1 et {MAX_PORTS_DISTANT}."
        )

    fichier = Path(fichier)
    fichier.parent.mkdir(parents=True, exist_ok=True)

    verrou = FileLock(str(fichier) + ".lock")

    try:
        with verrou.acquire(timeout=DELAI_VERROU):
            if fichier.exists():
                try:
                    historique = json.loads(
                        fichier.read_text(encoding="utf-8")
                    )
                except (json.JSONDecodeError, UnicodeDecodeError) as erreur:
                    raise RuntimeError(
                        "Historique des scans corrompu. Scan distant refusé."
                    ) from erreur
            else:
                historique = {}

            if not isinstance(historique, dict):
                raise RuntimeError("Format de l'historique invalide.")

            dernier_scan = historique.get(str(adresse), 0)

            if (
                not isinstance(dernier_scan, (int, float))
                or isinstance(dernier_scan, bool)
                or not math.isfinite(dernier_scan)
                or dernier_scan < 0
            ):
                raise RuntimeError("Horodatage de l'historique invalide.")

            maintenant = time.time()
            attente = DELAI_MIN - (maintenant - dernier_scan)

            if attente > 0:
                raise ValueError(
                    f"Attendez {int(attente) + 1} secondes avant ce scan."
                )

            historique[str(adresse)] = maintenant

            chemin_temporaire = None

            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=fichier.parent,
                    prefix=fichier.name + ".",
                    suffix=".tmp",
                    delete=False
                ) as temporaire:
                    json.dump(historique, temporaire, indent=4)
                    chemin_temporaire = Path(temporaire.name)

                os.replace(chemin_temporaire, fichier)

            finally:
                if chemin_temporaire and chemin_temporaire.exists():
                    chemin_temporaire.unlink()

    except Timeout as erreur:
        raise RuntimeError(
            "Impossible d'obtenir le verrouillage de l'historique."
        ) from erreur
