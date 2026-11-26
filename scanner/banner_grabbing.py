import socket

from config import TIMEOUT
from scanner.cibles import verifier_cible

PORTS_HTTP = {80, 8000, 8080}
TAILLE_MAX = 4096


def grab_banner(cible, port, timeout=TIMEOUT):
    """Renvoie la bannière d'un service, ou None."""
    ip = verifier_cible(cible)
    donnees = b""

    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            if port in PORTS_HTTP:
                requete = (
                    "HEAD / HTTP/1.1\r\n"
                    f"Host: {cible}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                )
                sock.sendall(requete.encode())

                # Lire jusqu'à la fin des en-têtes HTTP
                while b"\r\n\r\n" not in donnees and len(donnees) < TAILLE_MAX:
                    morceau = sock.recv(1024)
                    if not morceau:
                        break
                    donnees += morceau
            else:
                # SSH et FTP parlent en premier
                donnees = sock.recv(1024)
    except OSError:
        pass  # on garde ce qui a déjà été reçu

    texte = donnees.decode("utf-8", errors="replace").strip()
    return texte or None