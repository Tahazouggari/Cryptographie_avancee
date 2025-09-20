# Author: Taha ZOUGGARI
# Email: taha.zouggari@ecole.ensicaen.fr


# ENSICAEN — TP de Cryptographie Avancée (P-256, DH, ECDSA)


Ce dépôt implémente :
- Groupes finis sur **ℤₚ** et **𝔽₂ⁿ**
- **Courbes elliptiques sur corps premier** (P-256)
- **Loi de groupe** (addition/doublage de points) + multiplication scalaire
- **Diffie–Hellman** sur courbe elliptique (vérification fonctionnelle)
- **ECDSA** (signature / vérification) avec **vecteur de test NIST P-256**
- Extraction d’une **clé publique EC réelle** depuis un certificat Google (DER) et test d’appartenance à la courbe

---

## Arborescence

tp2/
├── pycache/
├── google.der # Certificat Google en DER (clé publique EC non compressée 04||X||Y)
├── google.pem # Certificat Google en PEM
├── groupe.py # Classes Group / SubGroup (+ loi EC, exp, verify, ECDSA)
├── lab1_utlis.py # Fonctions utilitaires (TP1/TP2)
├── readme.md # Ce fichier
└── testlab2.py # Tests P-256 : DH, extraction clé Google, vecteur NIST ECDSA