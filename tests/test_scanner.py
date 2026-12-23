
import socket
import socketserver
import threading
import unittest
from unittest.mock import patch

from scanner.cibles import verifier_cible
from scanner.scanner import scan_port, scan_ports, scanner
from scanner.service_detection import identifier_service


class FauxSSH(socketserver.BaseRequestHandler):
    """Faux serveur qui envoie seulement une bannière SSH."""

    def handle(self):
        try:
            self.request.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        except OSError:
            pass


class TestScanner(unittest.TestCase):

    def setUp(self):
        self.serveur = socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0),
            FauxSSH
        )
        self.port = self.serveur.server_address[1]

        threading.Thread(
            target=self.serveur.serve_forever,
            daemon=True
        ).start()

    def tearDown(self):
        self.serveur.shutdown()
        self.serveur.server_close()

    def test_cible_autorisee(self):
        self.assertEqual(verifier_cible("127.0.0.1"), "127.0.0.1")

    def test_cible_interdite(self):
        with self.assertRaises(ValueError):
            verifier_cible("8.8.8.8")

    def test_localhost_resolution_invalide(self):
        with patch(
            "scanner.cibles.socket.gethostbyname",
            return_value="127.0.0.2"
        ):
            with self.assertRaises(ValueError):
                verifier_cible("localhost")

    def test_scanme_ip_privee_refusee(self):
        with patch(
            "scanner.cibles.socket.gethostbyname",
            return_value="192.168.1.10"
        ):
            with self.assertRaises(ValueError):
                verifier_cible("scanme.nmap.org")

    def test_scanme_ip_publique_acceptee(self):
        with patch(
            "scanner.cibles.socket.gethostbyname",
            return_value="8.8.8.8"
        ):
            self.assertEqual(
                verifier_cible("scanme.nmap.org"),
                "8.8.8.8"
            )

    def test_erreur_resolution_dns(self):
        with patch(
            "scanner.cibles.socket.gethostbyname",
            side_effect=socket.gaierror
        ):
            with self.assertRaises(ValueError):
                verifier_cible("scanme.nmap.org")

    def test_port_ouvert(self):
        self.assertEqual(
            scan_port("127.0.0.1", self.port),
            "ouvert"
        )

    def test_port_invalide(self):
        with self.assertRaises(ValueError):
            scanner("127.0.0.1", [70000])

    def test_ports_booleens_refuses(self):
        for port in (True, False):
            with self.subTest(port=port):
                with self.assertRaises(ValueError):
                    scan_ports("127.0.0.1", [port])

    def test_ports_chaines_refusees(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", ["80"])

    def test_port_zero_refuse(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", [0])

    def test_port_superieur_limite_refuse(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", [65536])

    def test_port_negatif_refuse(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", [-1])

    def test_scan_port_booleen_refuse(self):
        with self.assertRaises(ValueError):
            scan_port("127.0.0.1", True)

    def test_scan_port_chaine_refuse(self):
        with self.assertRaises(ValueError):
            scan_port("127.0.0.1", "80")

    def test_banniere_inconnue(self):
        self.assertEqual(
            identifier_service("bonjour"),
            (None, None)
        )

    def test_scan_complet(self):
        resultat = scanner("127.0.0.1", [self.port])[0]
        self.assertEqual(resultat["service"], "OpenSSH")
        self.assertEqual(resultat["version"], "9.6")


if __name__ == "__main__":
    unittest.main()
