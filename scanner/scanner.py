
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
    """Teste un seul port sur une cible autorisée."""
    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not 1 <= port <= 65535
    ):
        raise ValueError(f"Port invalide : {port}")

    ip = verifier_cible(cible)

    # Appliquer la limitation de fréquence, même pour un seul port
    verifier_frequence(ip, 1)

    return tester_port(ip, port, timeout)

def scan_ports(cible, ports):
    """Scanne plusieurs ports avec limitation de fréquence."""
    ip = verifier_cible(cible)

    try:
        ports = list(ports)
    except TypeError as erreur:
        raise ValueError("Les ports doivent être fournis dans une séquence.") from erreur

    for port in ports:
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ValueError(f"Port invalide : {port}")

    ports = sorted(set(ports))

    verifier_frequence(ip, len(ports))

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executeur:
        etats = executeur.map(
            lambda p: tester_port(ip, p, TIMEOUT),
            ports
        )

        return [
            {
                "cible": cible,
                "ip": ip,
                "port": port,
                "etat": etat
            }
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
            banniere = grab_banner(
                resultat["ip"],
                resultat["port"],
                host=resultat["cible"]
            )

        service, version = identifier_service(banniere)

        resultat["service"] = service
        resultat["version"] = version
        resultat["banniere"] = banniere
        resultat["date"] = date

    return resultats
