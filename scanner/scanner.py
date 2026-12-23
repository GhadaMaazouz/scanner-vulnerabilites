import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from config import TIMEOUT, MAX_THREADS
from scanner.banner_grabbing import grab_banner
from scanner.cibles import verifier_cible
from scanner.limite import verifier_frequence
from scanner.service_detection import identifier_service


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
    verifier_frequence(ip, len(ports))    # AJOUTER 
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executeur:
        etats = executeur.map(lambda p: tester_port(ip, p, TIMEOUT), ports)

        return [
            {"cible": cible, "ip": ip, "port": port, "etat": etat}
            for port, etat in zip(ports, etats)
        ]


def scanner(cible, ports):
    """Scan complet : ports, bannières, services et versions."""
    resultats = scan_ports(cible, ports)
    date = datetime.now().astimezone().isoformat(timespec="seconds")

    for resultat in resultats:
        banniere = None

        # On lit la bannière des ports ouverts seulement
        if resultat["etat"] == "ouvert":
            banniere = grab_banner(resultat["cible"], resultat["port"])

        service, version = identifier_service(banniere)

        resultat["service"] = service
        resultat["version"] = version
        resultat["banniere"] = banniere
        resultat["date"] = date

    return resultats