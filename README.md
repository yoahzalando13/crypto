# CryptoMsg — TP Messagerie sécurisée avec Django

*ESTI — Fabrice RAZAFINDRAIBE*

Petite messagerie interne (inscription, boîte de réception, envoi de messages)
dans laquelle vous devez intégrer :

| Partie | Fichier à compléter | Propriété de sécurité |
|---|---|---|
| 1. Hachage (SHA-256) | `chat/crypto/hachage.py` | Intégrité |
| 2. Chiffrement symétrique AES-GCM | `chat/crypto/aes.py` | Confidentialité (clé partagée) |
| 3. Chiffrement asymétrique RSA-OAEP | `chat/crypto/rsa.py` | Confidentialité (clé publique) |
| 4. Mode hybride RSA + AES | *(déjà câblé dans `service.py`)* | Combine les deux |

L'application **fonctionne dès le départ** en mode « Aucun » (texte en clair).
Chaque fonction que vous implémentez débloque une nouvelle option.

---

## 1. Installation

```bash
python -m venv venv
source venv/bin/activate          # Windows : venv\Scripts\activate
pip install -r requirements.txt
python manage.py migrate
python manage.py createsuperuser  # facultatif (accès à /admin)
python manage.py runserver
```

Ouvrir http://127.0.0.1:8000, créer **deux comptes** (ex. `alice` et `bob`,
dans deux navigateurs ou une fenêtre privée) et s'envoyer des messages.

## 2. Structure du projet

```
messagerie/            configuration Django (settings.py contient AES_CLE_HEX)
chat/
  models.py            Profil (clés RSA) et Message (contenu, algorithme, empreinte...)
  views.py             réception, envoi, lecture, génération de clés, altération
  crypto/
    hachage.py   <-- À COMPLÉTER
    aes.py       <-- À COMPLÉTER
    rsa.py       <-- À COMPLÉTER
    service.py         lien entre l'application et vos fonctions (à lire !)
  tests.py             tests automatiques de votre travail
```

## 3. Vérifier son travail

```bash
python manage.py test chat
```

Au départ : `OK (skipped=13)`. Objectif : `OK` sans aucun test sauté.

## 4. Travail demandé

### Partie 1 — Hachage
1. Implémenter `calculer_empreinte()` et `verifier_empreinte()`.
2. Envoyer un message « Aucun » : l'intégrité doit afficher ✔ OK.
3. Utiliser le bouton **🧪 Simuler une altération** et modifier un mot.
   Que se passe-t-il ?
4. *Question* : un attaquant ayant accès à la base peut modifier le message
   **et** recalculer l'empreinte. Le hachage simple protège-t-il alors ?
   Que changerait un HMAC ou une signature RSA ?

### Partie 2 — AES
1. Implémenter `aes.chiffrer()` et `aes.dechiffrer()` (AES-GCM).
2. Envoyer un message AES et observer, sur la page du message,
   ce qui est **réellement stocké en base**.
3. Envoyer deux fois le même texte : les contenus stockés sont-ils identiques ? Pourquoi ?
4. Altérer un caractère du contenu chiffré : quelle erreur obtenez-vous ?
   Quel rôle joue le *tag* d'authentification de GCM ?
5. *Question* : tous les utilisateurs partagent la même clé (`AES_CLE_HEX`).
   Quel est le problème ? Où devrait-on stocker cette clé ?

### Partie 3 — RSA
1. Implémenter `generer_paire_cles()`, `rsa.chiffrer()`, `rsa.dechiffrer()`.
2. Chaque utilisateur génère ses clés via **Mes clés**.
3. Envoyer un message RSA. L'expéditeur peut-il relire son propre message ? Pourquoi ?
4. Envoyer un message RSA de plus de 300 caractères. Expliquer l'erreur.
5. Régénérer les clés du destinataire puis relire un ancien message RSA. Expliquer.

### Partie 4 — Hybride
1. Une fois AES et RSA faits, le mode **Hybride** fonctionne. Lire `service.py`
   et décrire le schéma (dessin attendu dans le compte rendu).
2. Vérifier qu'un long message passe désormais.
3. Comparer avec le fonctionnement de TLS ou de PGP.

### Pour aller plus loin (bonus)
- Ajouter une **signature numérique** RSA (PSS) du message par l'expéditeur.
- Remplacer le hash par un **HMAC**.
- Chiffrer la clé privée stockée avec un mot de passe (PBKDF2 / `BestAvailableEncryption`).
- Remplacer RSA par l'échange de clés **ECDH** (X25519).

## 5. Avertissements pédagogiques

Ce projet est volontairement simplifié et **ne doit pas être utilisé en production** :
- la clé AES est écrite en dur dans `settings.py` ;
- les clés privées RSA sont stockées **en clair sur le serveur**
  (une vraie messagerie de bout en bout les garde sur l'appareil de l'utilisateur) ;
- le bouton « altération » permet à un utilisateur de modifier la base.

Identifier et discuter ces faiblesses fait partie du TP.

## Documentation
- hashlib : https://docs.python.org/3/library/hashlib.html
- cryptography (AES-GCM) : https://cryptography.io/en/latest/hazmat/primitives/aead/
- cryptography (RSA) : https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/
