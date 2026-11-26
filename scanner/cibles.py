import socket

from config import IP_AUTORISEES, NOMS_AUTORISES


def verifier_cible(cible):
    cible = cible.strip().lower()

    if cible not in IP_AUTORISEES and cible not in NOMS_AUTORISES:
        raise ValueError(f"Cible non autorisée : {cible}")

    ip = socket.gethostbyname(cible)

    if cible == "localhost" and ip != "127.0.0.1":
        raise ValueError("localhost ne pointe pas vers 127.0.0.1")

    return ip