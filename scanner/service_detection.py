import re

DRAPEAUX = re.IGNORECASE | re.MULTILINE

SIGNATURES = [
    ("OpenSSH", re.compile(r"^SSH-[\d.]+-OpenSSH_(?:for_Windows_)?([\w.]+)", DRAPEAUX)),
    ("Apache", re.compile(r"^Server:\s*Apache/([\d.]+)", DRAPEAUX)),
    ("nginx", re.compile(r"^Server:\s*nginx/([\d.]+)", DRAPEAUX)),
    ("SimpleHTTP", re.compile(r"^Server:\s*SimpleHTTP/([\d.]+)", DRAPEAUX)),
    ("vsftpd", re.compile(r"^220.*\(vsFTPd ([\d.]+)\)", DRAPEAUX)),
]


def identifier_service(banniere):
    """Renvoie (service, version), ou (None, None)."""
    if not banniere:
        return None, None

    for service, motif in SIGNATURES:
        resultat = motif.search(banniere)
        if resultat:
            return service, resultat.group(1)

    return None, None