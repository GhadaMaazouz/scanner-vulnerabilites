import json
import time
from pathlib import Path

DELAI_MIN = 60          # secondes entre deux scans
MAX_PORTS_DISTANT = 20
FICHIER = Path(".dernier_scan.json")


def verifier_frequence(ip, nombre_ports, fichier=FICHIER):
    """Bloque les scans distants trop frequents ou trop larges."""
    if ip.startswith("127."):
        return  # votre propre PC

    if nombre_ports > MAX_PORTS_DISTANT:
        raise ValueError(f"Maximum {MAX_PORTS_DISTANT} ports par scan distant")

    try:
        historique = json.loads(fichier.read_text())
    except FileNotFoundError:
        historique = {}

    maintenant = time.time()
    attente = DELAI_MIN - (maintenant - historique.get(ip, 0))

    if attente > 0:
        raise ValueError(f"Attendez {int(attente) + 1} secondes avant ce scan")

    historique[ip] = maintenant
    fichier.write_text(json.dumps(historique))