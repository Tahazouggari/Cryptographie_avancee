# TP3 – Cryptographie Avancée

Auteur : **Taha ZOUGGARI** 
Majeur : **EPCS** 
Email : taha.zouggari@ecole.ensicaen.fr  

---

##  Description du projet

Ce projet correspond au **TP3 de Cryptographie Avancée**, réalisé dans le cadre de ma formation d’ingénieur à l’ENSICAEN.  
L’objectif est d’implémenter et de tester plusieurs briques cryptographiques modernes, en suivant les standards internationaux (NIST, RFC, FIPS).

Le travail est découpé en plusieurs parties indépendantes mais complémentaires :

---

##  Partie 1 : Certificat X.509 et ECDSA (P-384)

- Récupération du certificat TLS de `https://fr.wikipedia.org`.
- Parsing **ASN.1 DER** pour extraire le `TBSCertificate`.
- Calcul du **hash SHA-384** du TBS.
- Récupération de la clé publique de l’**autorité de certification** (CA) `Let's Encrypt E6`.
- Vérification de la **signature ECDSA P-384** (valeurs `r`, `s`) à l’aide de notre implémentation elliptique (classe `Group` et `SubGroup`).

---

##  Partie 2 : Courbes elliptiques binaires (B-163, sect163r2)

- Travail sur le corps fini binaire **GF(2^163)** avec polynôme irréductible :  
  `f(x) = x^163 + x^7 + x^6 + x^3 + 1`.
- Implémentation des opérations de base :
  - Addition (XOR),
  - Multiplication avec réduction,
  - Carré,
  - Inversion (algorithme d’Euclide étendu).
- Implémentation de la **loi de groupe** pour courbes elliptiques en caractéristique 2.
- Vérification de ECDH et signatures ECDSA sur B-163.

---

##  Partie 3 : X25519 (Montgomery)

- Implémentation du protocole de Diffie–Hellman sur la courbe de Montgomery :  
  `y² = x³ + A·x² + x`, avec `p = 2^255 - 19` et `A = 486662`.
- Gestion du **clamping** des scalaires :
  - Forçage des bits de sécurité.
  - Encodage en **little-endian**.
- Vérification des propriétés : 
  - Point opposé `P + (-P) = O`.
  - Test de l’**Euler criterion** sur les coordonnées publiques.
  - Égalité des clés partagées côté Alice et Bob.

---

##  Partie Supplémentaire : RSA backdoor (attaque sur génération piégée)

- Étude de schémas de génération de clés RSA backdoored :
  - **Génération 1** : insertion de `p` dans des bits cachés `R`.
  - **Génération 3** : insertion via une PRF (AES).
- Implémentation des attaques :
  - **Attack 2** : récupération de `p` par exponentiation modulaire et recherche locale.
  - **Attack 3** : récupération de `p` via **AES-ECB** et clé secrète.
- Validation de la faisabilité des attaques sur les vecteurs fournis.

---

##  Organisation des fichiers

- `groupe.py` : définition générique des groupes (Zp, courbes elliptiques, X25519, GF(2^n)...).
- `ecdsa_raw.py` : implémentation bas-niveau de ECDSA (sign/verify).
- `cert_lab3.py` : parsing DER, vérification certificat et signatures.
- `tests_lab3_part1.py` : tests sur certificat Wikipédia (ECDSA P-384).
- `tests_lab3_part2.py` : tests sur courbe binaire B-163.
- `tests_lab3_part3.py` : tests X25519.
- `tests_lab3_alternative.py` : exécution attaques RSA ( partie alternative ).

---

##  Utilisation

### Partie 1 : Certificat
```bash
python tests_lab3_part1.py
