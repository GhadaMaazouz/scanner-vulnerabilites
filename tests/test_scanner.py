import socketserver
import threading
import unittest

from scanner.cibles import verifier_cible
from scanner.scanner import scan_port, scanner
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
        # Le port 0 demande au système de choisir un port libre
        self.serveur = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FauxSSH)
        self.port = self.serveur.server_address[1]
        threading.Thread(target=self.serveur.serve_forever, daemon=True).start()

    def tearDown(self):
        self.serveur.shutdown()
        self.serveur.server_close()

    def test_cible_autorisee(self):
        self.assertEqual(verifier_cible("127.0.0.1"), "127.0.0.1")

    def test_cible_interdite(self):
        with self.assertRaises(ValueError):
            verifier_cible("8.8.8.8")

    def test_port_ouvert(self):
        self.assertEqual(scan_port("127.0.0.1", self.port), "ouvert")

    def test_port_invalide(self):
        with self.assertRaises(ValueError):
            scanner("127.0.0.1", [70000])

    def test_banniere_inconnue(self):
        self.assertEqual(identifier_service("bonjour"), (None, None))

    def test_scan_complet(self):
        resultat = scanner("127.0.0.1", [self.port])[0]
        self.assertEqual(resultat["service"], "OpenSSH")
        self.assertEqual(resultat["version"], "9.6")


if __name__ == "__main__":
    unittest.main()