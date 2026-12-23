
# Scanner de vulnérabilités avec suivi dans le temps

## 1. Présentation

Ce projet est un outil de cybersécurité développé en Python permettant de scanner des machines autorisées, d'identifier les ports TCP ouverts, de détecter les services et leurs versions, de rechercher des vulnérabilités CVE et de suivre les changements de sécurité dans le temps.

Le projet s'inscrit dans le cadre de l'automatisation de la sécurité informatique et du monitoring continu.

## 2. Fonctionnalités

### Scan réseau
- Scan multithread des ports TCP.
- Vérification des cibles autorisées.
- Détection des ports ouverts et fermés.
- Gestion des erreurs réseau et DNS.
- Limitation de la fréquence des scans distants.

### Identification des services
- Banner grabbing.
- Extraction des informations des services.
- Détection des versions.
- Reconnaissance de OpenSSH, Apache, nginx, SimpleHTTP et vsftpd.

### Analyse des vulnérabilités
- Recherche de CVE à travers l'API officielle NVD.
- Récupération des descriptions et scores CVSS.
- Classification de la gravité : NONE, LOW, MEDIUM, HIGH, CRITICAL.
- Extraction des critères CPE.
- Comparaison des versions détectées avec les plages de versions vulnérables.
- Identification des correspondances potentielles.

Une correspondance CVE/CPE ne constitue pas une preuve d'exploitabilité.

### Historique et monitoring
- Enregistrement des résultats dans une base SQLite.
- Conservation de l'historique des scans.
- Comparaison des deux derniers scans.
- Détection des changements de ports, services et versions.
- Exécution automatique de scans périodiques.

### Rapports
- Génération de rapports JSON.
- Génération de rapports CSV.
- Conservation des rapports dans le dossier `reports/`.

## 3. Technologies utilisées

- Python 3
- Socket
- ThreadPoolExecutor
- Regular Expressions (re)
- Requests
- SQLite3
- Schedule
- Filelock
- API NVD
- CVE et CVSS

## 4. Installation

### Prérequis
- Python 3.10 ou supérieur.
- Git.
- Connexion Internet pour consulter l'API NVD.

### Installation sous Windows (Git Bash)

```bash
git clone https://github.com/GhadaMaazouz/scanner-vulnerabilites.git
cd scanner-vulnerabilites

python -m venv .venv
source .venv/Scripts/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 5. Utilisation

### Afficher l'aide

```bash
python main.py --help
```

### Scanner une machine locale

```bash
python main.py
```

### Scanner des ports précis

```bash
python main.py --cible 127.0.0.1 --ports 22 80 443 8080
```

### Rechercher les vulnérabilités CVE

```bash
python main.py --cible 127.0.0.1 --ports 22 80 --cve
```

### Générer un rapport JSON

```bash
python main.py --cible 127.0.0.1 --ports 22 80 --json
```

### Générer un rapport CSV

```bash
python main.py --cible 127.0.0.1 --ports 22 80 --csv
```

### Consulter l'historique

```bash
python main.py --cible 127.0.0.1 --historique
```

### Activer le scan périodique

```bash
python main.py --cible 127.0.0.1 --ports 22 80 --periodique --intervalle 5
```

L'intervalle est exprimé en minutes. Le premier scan est exécuté immédiatement.

Pour arrêter le monitoring, utiliser `Ctrl + C`.

## 6. Architecture du projet

```text
scanner-vulnerabilites/
│
├── config.py
├── main.py
│
├── scanner/
│   ├── cibles.py
│   ├── scanner.py
│   ├── banner_grabbing.py
│   ├── service_detection.py
│   └── limite.py
│
├── vulnerability/
│   ├── nvd_client.py
│   ├── cve_matcher.py
│   └── severity.py
│
├── database/
│   └── db.py
│
├── monitoring/
│   └── comparaison.py
│
├── reports/
│   └── generateur.py
│
└── tests/
    ├── test_scanner.py
    ├── test_fonctionnalites.py
    ├── test_limite.py
    └── test_cve.py
```

## 7. Tests automatisés

Exécuter tous les tests :

```bash
python -m unittest discover -s tests -v
```

Les tests couvrent notamment :
- La validation des cibles et des ports.
- Le scan réseau.
- La limitation de fréquence.
- L'enregistrement SQLite.
- La comparaison historique.
- La génération des rapports.
- La recherche et la comparaison des CVE.

Dernière vérification : 40 tests réussis.

## 8. Limites connues

- Scan TCP et IPv4.
- Pas de lecture des bannières HTTPS/TLS.
- Lecture des bannières HTTP sur les ports 80, 8000 et 8080.
- La détection dépend des informations communiquées par les services.
- Certaines versions ou plages CPE peuvent nécessiter une analyse complémentaire.
- Une correspondance avec une CVE ne garantit pas qu'une machine est exploitable.

## 9. Sécurité et utilisation responsable

Ce scanner doit être utilisé uniquement sur :
- `127.0.0.1`.
- Des machines appartenant à l'utilisateur ou pour lesquelles il dispose d'une autorisation explicite.
- `scanme.nmap.org`, dans le respect des conditions d'utilisation du service.

Les limitations de fréquence et de nombre de ports contribuent à réduire l'impact des scans distants.

## 10. Auteur

Projet académique — Automatisation de la sécurité informatique.
