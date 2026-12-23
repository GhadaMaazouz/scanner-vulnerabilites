import sqlite3
from pathlib import Path
from contextlib import contextmanager

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "scanner.db"


@contextmanager
def obtenir_connexion():
    connexion = sqlite3.connect(DB_PATH)
    connexion.row_factory = sqlite3.Row

    try:
        yield connexion
        connexion.commit()
    except Exception:
        connexion.rollback()
        raise
    finally:
        connexion.close()


def initialiser_base():
    with obtenir_connexion() as connexion:
        connexion.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cible TEXT NOT NULL,
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                etat TEXT NOT NULL,
                service TEXT,
                version TEXT,
                banniere TEXT,
                date_scan TEXT NOT NULL
            )
        """)


def enregistrer_scan(resultats):
    with obtenir_connexion() as connexion:
        for resultat in resultats:
            connexion.execute("""
                INSERT INTO scans (
                    cible, ip, port, etat,
                    service, version, banniere, date_scan
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                resultat["cible"],
                resultat["ip"],
                resultat["port"],
                resultat["etat"],
                resultat["service"],
                resultat["version"],
                resultat["banniere"],
                resultat["date"]
            ))