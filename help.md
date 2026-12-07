## hachage
import hashlib
# QUOI : importe le module de hachage de la bibliothèque standard Python.
# POURQUOI : il fournit SHA-256, MD5, SHA-3… sans rien installer, et son implémentation est fiable.

import hmac
# QUOI : importe le module HMAC de la bibliothèque standard.
# POURQUOI : ici, on s'en sert seulement pour compare_digest (comparaison à temps constant).

ALGORITHME = "sha256"
# QUOI : constante qui nomme l'algorithme choisi.
# POURQUOI : documenter le choix à un seul endroit.
#   ⚠ Elle n'est pas utilisée dans votre code, qui appelle hashlib.sha256 directement.
#   Pour l'exploiter : hashlib.new(ALGORITHME, donnees).

def calculer_empreinte(texte: str) -> str:
# QUOI : définit une fonction qui reçoit un texte (str) et renvoie un texte (str).
# POURQUOI : les annotations de type fixent le contrat. On renvoie un str pour pouvoir le stocker en base.

    donnees = texte.encode("utf-8")
    # QUOI : convertit la chaîne en octets (bytes), encodés en UTF-8.
    # POURQUOI : un hash travaille sur des octets, pas sur des caractères. UTF-8 gère les accents (é, à…).
    #   Il faut TOUJOURS utiliser le même encodage, sinon un même texte donnerait un hash différent.

    return hashlib.sha256(donnees).hexdigest()
    # QUOI : calcule le SHA-256 (32 octets), puis le convertit en 64 caractères hexadécimaux.
    # POURQUOI : SHA-256 est sûr (on sait fabriquer des collisions pour MD5 et SHA-1).
    #   L'hexadécimal donne un texte lisible, facile à stocker et à comparer.

def verifier_empreinte(texte: str, empreinte: str) -> bool:
# QUOI : fonction qui répond True ou False : « ce texte correspond-il à cette empreinte ? »
# POURQUOI : c'est l'étape de contrôle d'intégrité lors de la lecture d'un message.

    return hmac.compare_digest(calculer_empreinte(texte), empreinte)
    # QUOI : recalcule l'empreinte du texte et la compare à celle reçue.
    # POURQUOI : 1) un hash ne s'inverse pas, donc on ne peut que recalculer et comparer ;
    #   2) compare_digest met toujours le même temps, alors que « == » s'arrête à la première
    #      différence, ce qui permettrait une attaque temporelle (deviner l'empreinte caractère par caractère).


import base64
# QUOI : importe l'encodage base64.
# POURQUOI : il transforme des octets binaires en texte ASCII, que l'on peut stocker en base ou envoyer en JSON.

import os
# QUOI : importe le module système.
# POURQUOI : pour os.urandom, un générateur aléatoire de qualité cryptographique.
#   Le module « random » est prévisible, donc interdit en cryptographie.

# noqa: F401   (le commentaire en fin des deux lignes d'import)
# QUOI : demande au linter (flake8) de ne pas signaler un import inutilisé.
# POURQUOI : dans le squelette, ces imports n'étaient pas encore utilisés. Maintenant ils le sont, vous pouvez retirer ce commentaire.

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
# QUOI : importe AES en mode GCM depuis la bibliothèque cryptography.
# POURQUOI : on ne programme jamais sa propre cryptographie. GCM est un mode « AEAD » :
#   il chiffre ET authentifie (il détecte toute modification).

def chiffrer(texte: str, cle: bytes) -> str:
# QUOI : reçoit le texte en clair et une clé en octets, renvoie une chaîne base64.
# POURQUOI : AES utilise une clé brute de 16, 24 ou 32 octets (AES-128, AES-192 ou AES-256).

    nonce = os.urandom(12)
    # QUOI : tire 12 octets aléatoires.
    # POURQUOI : 12 octets (96 bits) est la taille recommandée pour GCM. Le nonce doit être unique à chaque message :
    #   s'il est réutilisé avec la même clé, un attaquant peut obtenir le XOR des deux messages et forger des tags.

    chiffre = AESGCM(cle).encrypt(nonce, texte.encode("utf-8"), None)
    # QUOI : crée le chiffreur avec la clé, puis chiffre le texte converti en octets.
    #   Le résultat est le texte chiffré suivi d'un tag d'authentification de 16 octets.
    # POURQUOI : le tag permettra de détecter une altération au déchiffrement.
    #   Le « None » correspond aux « données associées » (AAD), authentifiées mais non chiffrées. On n'en a pas besoin ici.

    return base64.b64encode(nonce + chiffre).decode("ascii")
    # QUOI : colle le nonce devant le chiffré, encode le tout en base64, puis convertit en str.
    # POURQUOI : le nonce n'est pas secret mais il est indispensable pour déchiffrer, donc on le transporte avec le message.
    #   La base64 rend le résultat stockable comme du texte (c'est le format imposé par l'application).

def dechiffrer(donnees_b64: str, cle: bytes) -> str:
# QUOI : opération inverse : chaîne base64 → texte en clair.

    brut = base64.b64decode(donnees_b64)
    # QUOI : décode la base64 pour retrouver les octets d'origine.
    # POURQUOI : AES travaille sur des octets, pas sur du texte base64.

    nonce, chiffre = brut[:12], brut[12:]
    # QUOI : découpe les 12 premiers octets (le nonce) et garde le reste (chiffré + tag).
    # POURQUOI : c'est la convention fixée dans chiffrer(). Le nonce a une taille fixe, donc pas besoin de séparateur.

    clair = AESGCM(cle).decrypt(nonce, chiffre, None)
    # QUOI : vérifie d'abord le tag, puis déchiffre.
    # POURQUOI : si un seul octet a été modifié, ou si la clé est mauvaise, une exception InvalidTag est levée
    #   au lieu de renvoyer un texte corrompu. Le None doit être identique à celui utilisé au chiffrement.

    return clair.decode("utf-8")
    # QUOI : reconvertit les octets en texte.
    # POURQUOI : avec le même encodage qu'au chiffrement (UTF-8), sinon les accents seraient abîmés.
    


import base64
# QUOI : importe l'encodage base64.
# POURQUOI : il transforme des octets binaires en texte ASCII, que l'on peut stocker en base ou envoyer en JSON.

import os
# QUOI : importe le module système.
# POURQUOI : pour os.urandom, un générateur aléatoire de qualité cryptographique.
#   Le module « random » est prévisible, donc interdit en cryptographie.

# noqa: F401   (le commentaire en fin des deux lignes d'import)
# QUOI : demande au linter (flake8) de ne pas signaler un import inutilisé.
# POURQUOI : dans le squelette, ces imports n'étaient pas encore utilisés. Maintenant ils le sont, vous pouvez retirer ce commentaire.

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
# QUOI : importe AES en mode GCM depuis la bibliothèque cryptography.
# POURQUOI : on ne programme jamais sa propre cryptographie. GCM est un mode « AEAD » :
#   il chiffre ET authentifie (il détecte toute modification).

def chiffrer(texte: str, cle: bytes) -> str:
# QUOI : reçoit le texte en clair et une clé en octets, renvoie une chaîne base64.
# POURQUOI : AES utilise une clé brute de 16, 24 ou 32 octets (AES-128, AES-192 ou AES-256).

    nonce = os.urandom(12)
    # QUOI : tire 12 octets aléatoires.
    # POURQUOI : 12 octets (96 bits) est la taille recommandée pour GCM. Le nonce doit être unique à chaque message :
    #   s'il est réutilisé avec la même clé, un attaquant peut obtenir le XOR des deux messages et forger des tags.

    chiffre = AESGCM(cle).encrypt(nonce, texte.encode("utf-8"), None)
    # QUOI : crée le chiffreur avec la clé, puis chiffre le texte converti en octets.
    #   Le résultat est le texte chiffré suivi d'un tag d'authentification de 16 octets.
    # POURQUOI : le tag permettra de détecter une altération au déchiffrement.
    #   Le « None » correspond aux « données associées » (AAD), authentifiées mais non chiffrées. On n'en a pas besoin ici.

    return base64.b64encode(nonce + chiffre).decode("ascii")
    # QUOI : colle le nonce devant le chiffré, encode le tout en base64, puis convertit en str.
    # POURQUOI : le nonce n'est pas secret mais il est indispensable pour déchiffrer, donc on le transporte avec le message.
    #   La base64 rend le résultat stockable comme du texte (c'est le format imposé par l'application).

def dechiffrer(donnees_b64: str, cle: bytes) -> str:
# QUOI : opération inverse : chaîne base64 → texte en clair.

    brut = base64.b64decode(donnees_b64)
    # QUOI : décode la base64 pour retrouver les octets d'origine.
    # POURQUOI : AES travaille sur des octets, pas sur du texte base64.

    nonce, chiffre = brut[:12], brut[12:]
    # QUOI : découpe les 12 premiers octets (le nonce) et garde le reste (chiffré + tag).
    # POURQUOI : c'est la convention fixée dans chiffrer(). Le nonce a une taille fixe, donc pas besoin de séparateur.

    clair = AESGCM(cle).decrypt(nonce, chiffre, None)
    # QUOI : vérifie d'abord le tag, puis déchiffre.
    # POURQUOI : si un seul octet a été modifié, ou si la clé est mauvaise, une exception InvalidTag est levée
    #   au lieu de renvoyer un texte corrompu. Le None doit être identique à celui utilisé au chiffrement.

    return clair.decode("utf-8")
    # QUOI : reconvertit les octets en texte.
    # POURQUOI : avec le même encodage qu'au chiffrement (UTF-8), sinon les accents seraient abîmés.