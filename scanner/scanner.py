import socket
from concurrent.futures import ThreadPoolExecutor

from config import TIMEOUT, MAX_THREADS
from scanner.cibles import verifier_cible


def tester_port(ip, port, timeout):
    """Teste un port sur une IP déjà vérifiée."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "ouvert"
    except ConnectionRefusedError:
        return "ferme"
    except TimeoutError:
        return "filtre"
    except OSError:
        return "erreur"


def scan_port(cible, port, timeout=TIMEOUT):
    ip = verifier_cible(cible)
    return tester_port(ip, port, timeout)


def scan_ports(cible, ports):
    ip = verifier_cible(cible)
    ports = sorted(set(ports))

    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"Port invalide : {port}")

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executeur:
        etats = executeur.map(lambda p: tester_port(ip, p, TIMEOUT), ports)

        return [
            {"cible": cible, "ip": ip, "port": port, "etat": etat}
            for port, etat in zip(ports, etats)
        ]