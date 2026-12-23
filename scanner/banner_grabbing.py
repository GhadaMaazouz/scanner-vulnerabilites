import socket

from config import TIMEOUT

PORTS_HTTP = {80, 8000, 8080}
TAILLE_MAX = 4096


def grab_banner(ip, port, timeout=TIMEOUT, host=None):
    """Récupère la bannière d'un service réseau."""
    donnees = b""

    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            if port in PORTS_HTTP:
                nom_hote = host or ip

                requete = (
                    "HEAD / HTTP/1.1\r\n"
                    f"Host: {nom_hote}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                )
                sock.sendall(requete.encode())

                while b"\r\n\r\n" not in donnees and len(donnees) < TAILLE_MAX:
                    taille_restante = TAILLE_MAX - len(donnees)
                    morceau = sock.recv(min(1024, taille_restante))

                    if not morceau:
                        break

                    donnees += morceau

            else:
                donnees = sock.recv(1024)

    except OSError:
        pass

    texte = donnees.decode("utf-8", errors="replace").strip()
    return texte or None