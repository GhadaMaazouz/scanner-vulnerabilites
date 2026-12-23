import ipaddress
import socket

from config import IP_AUTORISEES, NOMS_AUTORISES


def verifier_cible(cible):
    """Vérifie qu'une cible appartient à la liste autorisée."""

    if not isinstance(cible, str):
        raise ValueError("La cible doit être une chaîne de caractères.")

    cible = cible.strip().lower()

    if cible not in IP_AUTORISEES and cible not in NOMS_AUTORISES:
        raise ValueError(f"Cible non autorisée : {cible}")

    try:
        ip = socket.gethostbyname(cible)
        adresse = ipaddress.ip_address(ip)

    except (socket.gaierror, ValueError) as erreur:
        raise ValueError(
            f"Impossible de résoudre la cible : {cible}"
        ) from erreur

    if cible == "localhost" and ip != "127.0.0.1":
        raise ValueError("localhost ne pointe pas vers 127.0.0.1")

    if cible == "scanme.nmap.org" and not adresse.is_global:
        raise ValueError(
            "La résolution de scanme.nmap.org ne renvoie pas "
            "une adresse IP publique."
        )

    return ip