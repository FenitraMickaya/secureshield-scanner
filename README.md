# SecureShield — scanner statique de scripts suspects (Batch / Shell)

Outil pédagogique d'analyse **statique** de scripts Batch (`.bat`, `.cmd`) et
Shell (`.sh`, `.bash`) potentiellement malveillants. Le scanner ne lance
jamais le fichier analysé : il lit son texte, suit les variables et applique
une base de règles inspirées de MITRE ATT&CK.

- **Moteur** : `virus_scanner.py` (Python 3, bibliothèque standard uniquement)
- **Interface graphique** : `scanner_gui.py` (Tkinter) — « SecureShield »
- **Règles** : signatures intégrées (obfuscation, indirection de variables,
  PowerShell, reverse shell, persistance, destruction, auto-suppression…)
  + règles YARA fournies dans `lab_rules.yar` et `payload_shell.yara`
- **Sortie** : rapport texte, export JSON, score / verdict, IOCs et mapping MITRE

> Projet réalisé dans un cadre de **labo défensif**. Les échantillons de test
> (`Virus.batch`, `virus.sh`) sont des scripts actifs : ils sont exclus du dépôt
> par `.gitignore` et ne doivent jamais être exécutés. L'analyse détaillée d'un
> échantillon type est disponible dans [`ANALYSE.md`](ANALYSE.md).

## Prérequis

- Python 3.9+
- Tkinter pour l'interface (`sudo pacman -S tk` / `sudo apt install python3-tk`)

## Utilisation

Ligne de commande :

```bash
python3 virus_scanner.py chemin/vers/script.bat
python3 virus_scanner.py -v chemin/vers/script.sh      # descriptions détaillées
python3 virus_scanner.py script.bat --json rapport.json
```

Code retour : `0` = aucune détection, `1` = détections présentes, `2` = erreur
de lecture.

Interface graphique :

```bash
python3 scanner_gui.py [fichier]
```

## Structure

```
VIrus v-final/
├── virus_scanner.py     # moteur d'analyse statique + CLI
├── scanner_gui.py       # interface graphique SecureShield (Tkinter)
├── lab_rules.yar        # règles YARA (reverse shell Linux, batch obfusqué…)
├── payload_shell.yara   # règles YARA complémentaires
├── ANALYSE.md           # analyse pas à pas d'un échantillon batch obfusqué
└── design attendu.png   # maquette de référence de l'interface
```

## Avertissement

Ce dépôt ne contient aucun code malveillant actif. Les règles et le scanner
servent uniquement à la détection et à l'apprentissage de l'analyse statique.
