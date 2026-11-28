cd ~/devoir_wazuh
cat find_flag.py
#!/usr/bin/env python3
"""
find_flag.py - Retrouve le flag cache dans wazuh_alerts_advanced_ctf.pdf
Utilisation : python3 find_flag.py wazuh_alerts_advanced_ctf.pdf
Prerequis   : pypdf  (pip install pypdf)
"""
import sys
import re
import json
import base64
from pypdf import PdfReader


# ETAPE 1 : Extraire le texte du PDF
def lire_pdf(chemin):
    reader = PdfReader(chemin)
    texte = ""
    for page in reader.pages:
        texte += (page.extract_text() or "") + " "
    # On remplace les retours a la ligne et espaces multiples par un seul espace
    return re.sub(r"\s+", " ", texte)


# ETAPE 2 : Reconstituer chaque alerte sous forme d'objet JSON
# (chaque alerte commence par {"timestamp" ...)
def extraire_alertes(texte):
    decoder = json.JSONDecoder()
    alertes = []
    pos = 0
    while True:
        debut = texte.find('{"timestamp"', pos)
        if debut == -1:          # plus d'alerte a lire
            break
        try:
            alerte, fin = decoder.raw_decode(texte, debut)
            alertes.append(alerte)
            pos = fin
        except json.JSONDecodeError:
            pos = debut + 1      # alerte abimee : on l'ignore
    return alertes


# ETAPE 3 : Ne garder que la chaine d'attaque (champ chain_id)
# Les alertes sans chain_id sont du bruit : faux positifs, red herrings
def nettoyer(s):
    # Le PDF ajoute parfois des espaces au milieu des mots (ex : "ATTACK- ALPHA")
    return re.sub(r"\s+", "", str(s))


def filtrer_chaine(alertes):
    chaine = [a for a in alertes if "chain_id" in a]
    chaine.sort(key=lambda a: nettoyer(a["timestamp"]))   # tri chronologique
    return chaine


# ETAPE 4 : Chercher les fragments base64 caches dans les logs
MOTIFS = [
    r"\.cache_([A-Za-z0-9]+)",       # nom de fichier telecharge (curl)
    r"--beacon ([A-Za-z0-9]+)",      # tache cron (persistance)
    r"beacon data: ([A-Za-z0-9]+)",  # communication C2
    r"\.systemd-([A-Za-z0-9]+)",     # fichier cache dans /var/tmp
]


def extraire_fragments(chaine):
    fragments = []
    for alerte in chaine:
        log = alerte.get("full_log", "")
        for motif in MOTIFS:
            m = re.search(motif, log)
            if m:
                # Un meme fragment peut apparaitre dans plusieurs alertes :
                # on ne le garde qu'une seule fois
                if m.group(1) not in fragments:
                    fragments.append(m.group(1))
    return fragments


# ETAPE 5 : Assembler les fragments et decoder le base64
def decoder(s):
    try:
        # On ajoute le padding "=" necessaire au base64
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode()
    except Exception:
        return None


def flag_valide(res):
    # Un flag valide commence par Wazuh{, finit par } et est lisible
    return bool(res) and res.startswith("Wazuh{") and res.endswith("}") and res.isprintable()


def trouver_flag(fragments):
    assemble = "".join(fragments)
    print("Base64 assemble :", assemble)

    # Essai 1 : decodage direct
    res = decoder(assemble)
    if flag_valide(res):
        return res

    # Essai 2 : un caractere parasite (leurre) peut se trouver au debut
    # d'un fragment. On retire le 1er caractere de chaque fragment, un par un.
    for k in range(len(fragments)):
        essai = "".join(f[1:] if i == k else f for i, f in enumerate(fragments))
        res = decoder(essai)
        if flag_valide(res):
            print(f"(Caractere parasite '{fragments[k][0]}' retire du fragment n°{k + 1})")
            return res
    return None


# PROGRAMME PRINCIPAL
def main():
    if len(sys.argv) < 2:
        print("Utilisation : python3 find_flag.py fichier.pdf")
        sys.exit(1)

    texte = lire_pdf(sys.argv[1])
    alertes = extraire_alertes(texte)
    print(f"[1] Nombre d'alertes lues : {len(alertes)}")

    chaine = filtrer_chaine(alertes)
    print(f"[2] Alertes de la chaine d'attaque : {len(chaine)}")

    fragments = extraire_fragments(chaine)
    print(f"[3] Fragments trouves : {fragments}")

    flag = trouver_flag(fragments)
    print()
    print("FLAG =", flag if flag else "Flag non trouve")


if __name__ == "__main__":
    main()
