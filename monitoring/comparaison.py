from database.db import obtenir_connexion


def recuperer_deux_derniers_scans(cible):
    with obtenir_connexion() as connexion:
        scans = connexion.execute("""
            SELECT date_scan
            FROM scans
            WHERE cible = ?
            GROUP BY date_scan
            ORDER BY date_scan DESC
            LIMIT 2
        """, (cible,)).fetchall()

        if len(scans) < 2:
            return None, None

        dernier_scan = connexion.execute("""
            SELECT * FROM scans
            WHERE cible = ? AND date_scan = ?
            ORDER BY id
        """, (cible, scans[0]["date_scan"])).fetchall()

        precedent_scan = connexion.execute("""
            SELECT * FROM scans
            WHERE cible = ? AND date_scan = ?
            ORDER BY id
        """, (cible, scans[1]["date_scan"])).fetchall()

        return precedent_scan, dernier_scan


def comparer_scans(scan_precedent, scan_recent):
    anciens = {
        ligne["port"]: dict(ligne)
        for ligne in scan_precedent
    }

    nouveaux = {
        ligne["port"]: dict(ligne)
        for ligne in scan_recent
    }

    ports_ouverts = []
    ports_fermes = []
    changements = []

    for port, resultat in nouveaux.items():
        ancien = anciens.get(port)

        if ancien is None:
            if resultat["etat"] == "ouvert":
                ports_ouverts.append(port)
            continue

        if ancien["etat"] != "ouvert" and resultat["etat"] == "ouvert":
            ports_ouverts.append(port)

        elif ancien["etat"] == "ouvert" and resultat["etat"] != "ouvert":
            ports_fermes.append(port)

        elif (
            ancien["service"] != resultat["service"]
            or ancien["version"] != resultat["version"]
        ):
            changements.append({
                "port": port,
                "ancien_service": ancien["service"],
                "nouveau_service": resultat["service"],
                "ancienne_version": ancien["version"],
                "nouvelle_version": resultat["version"]
            })

    return {
        "ports_ouverts": ports_ouverts,
        "ports_fermes": ports_fermes,
        "changements": changements
    }
