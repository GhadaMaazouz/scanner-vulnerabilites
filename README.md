# Scanner de vulnérabilités

Mini-projet « Automatisation securite ».

## Fonctions disponibles
- Controle des cibles autorisees
- Scan multithread des ports TCP
- Lecture des bannieres
- Identification des services et versions

La recherche des CVE, l'historique et la comparaison ne sont pas
encore decrits dans ce document.

## Installation (Windows, Git Bash)
```bash
git clone https://github.com/GhadaMaazouz/scanner-vulnerabilites.git
cd scanner-vulnerabilites
python -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements.txt
```

## Utilisation
```bash
python main.py --cible localhost --ports 22 80 8080
python main.py --help
python main.py
```
Le programme scanne `127.0.0.1` sur les ports definis dans `config.py`.

## Tests
```bash
python -m unittest discover -s tests -v
```

## Structure
 Fichier et son Role

`config.py` : Reglages et cibles autorisees 
`scanner/cibles.py` : Controle des cibles 
`scanner/scanner.py` : Scan des ports et assemblage 
`scanner/banner_grabbing.py` : Lecture des bannieres 
`scanner/service_detection.py` : Services et versions 
`main.py` : Lancement du programme 
`tests/test_scanner.py` : Tests automatises 

## Limites
- TCP et IPv4 seulement
- Pas de lecture des bannieres HTTPS
- Bannieres HTTP lues sur lesports80, 8000 et 8080
- Services reconnus : OpenSSH, Apache, nginx, SimpleHTTP, vsftpd
- Une banniere peut etre absente ou trompeuse

## Cadre d'utilisation
Scanner uniquement `127.0.0.1`, vos propres machines et `scanme.nmap.org`.