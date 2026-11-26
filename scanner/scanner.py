import socket

from config import TIMEOUT
from scanner.cibles import verifier_cible


def scan_port(cible, port, timeout=TIMEOUT):
    ip = verifier_cible(cible)

    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "ouvert"
    except ConnectionRefusedError:
        return "ferme"
    except TimeoutError:
        return "filtre"
    except OSError:
        return "erreur"