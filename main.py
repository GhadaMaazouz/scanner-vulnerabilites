from config import PORTS
from scanner.scanner import scanner


def main():
    cible = "127.0.0.1"
    print(f"Scan de la cible : {cible}\n")

    resultats = scanner(cible, PORTS)

    print(f"{'PORT':<8}{'ETAT':<10}{'SERVICE':<15}VERSION")
    for r in resultats:
        service = r["service"] or "-"
        version = r["version"] or "-"
        print(f"{r['port']:<8}{r['etat']:<10}{service:<15}{version}")


if __name__ == "__main__":
    main()