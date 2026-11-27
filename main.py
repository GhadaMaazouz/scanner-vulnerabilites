import argparse

from config import PORTS
from scanner.scanner import scanner


def lire_arguments():
    analyseur = argparse.ArgumentParser(
        description="Scanner de ports et de services (cibles autorisées)."
    )
    analyseur.add_argument(
        "--cible", default="127.0.0.1",
        help="machine à scanner (défaut : 127.0.0.1)"
    )
    analyseur.add_argument(
        "--ports", nargs="+", type=int, default=PORTS,
        help="ports à tester, séparés par des espaces"
    )
    return analyseur.parse_args()


def main():
    args = lire_arguments()
    print(f"Scan de la cible : {args.cible}\n")

    try:
        resultats = scanner(args.cible, args.ports)
    except ValueError as erreur:
        print(f"Erreur : {erreur}")
        return 1
    except OSError as erreur:
        print(f"Erreur réseau : {erreur}")
        return 1

    print(f"{'PORT':<8}{'ETAT':<10}{'SERVICE':<15}VERSION")
    for r in resultats:
        service = r["service"] or "-"
        version = r["version"] or "-"
        print(f"{r['port']:<8}{r['etat']:<10}{service:<15}{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())