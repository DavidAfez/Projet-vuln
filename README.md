# Auto Attacks Simulation Tool

Projet 1 du module Sécurité Logicielle (ISEP, 2026-2027). Soutenance mi-janvier 2027.

L'outil prend l'IP d'une cible et lance dessus une série d'attaques pour trouver
des vulnérabilités web et réseau, puis sort un rapport. Il y a une interface web
pour piloter tout ça.

Le point à garder en tête : le sujet interdit nmap, hydra, sqlmap et compagnie. On
réimplémente les attaques nous-mêmes (sockets, requêtes HTTP, threads). C'est le but
de l'exercice, et c'est ce sur quoi on sera noté.

On a aussi prévu deux choses pour sortir du lot par rapport aux autres groupes : un
score de risque global calculé à partir des failles trouvées, et un enchaînement
d'attaques (par exemple le brute force récupère un mot de passe, et l'outil s'en sert
pour se connecter et tester les pages protégées).

## Installation (Windows)

On a perdu pas mal de temps sur la config au début, donc autant vous éviter les
mêmes galères.

Git, si vous ne l'avez pas :

```powershell
winget install --id Git.Git -e --source winget
```

Python :

```powershell
winget install --id Python.Python.3.12 -e --source winget
```

Après chaque installation, fermez complètement VS Code et rouvrez-le. Si vous fermez
juste l'onglet du terminal ça ne suffit pas, il garde l'ancienne config et ne voit
pas le nouveau programme.

Si après ça `git` ou `python` renvoie toujours "not recognized", c'est un problème de
PATH classique sous Windows. Le plus propre est de redémarrer le PC une fois, ça règle
le problème définitivement. Si vous voulez continuer sans redémarrer tout de suite,
collez cette ligne au début de chaque terminal :

```powershell
$env:Path = "$env:LOCALAPPDATA\Programs\Python\Python312;$env:LOCALAPPDATA\Programs\Python\Python312\Scripts;C:\Program Files\Git\cmd;" + $env:Path
```

Un cas particulier : si `python` vous ouvre le Microsoft Store au lieu de lancer
Python, c'est l'alias d'exécution de Windows. La ligne ci-dessus le contourne (elle met
le vrai Python en premier dans le PATH). Sinon vous pouvez le désactiver dans
Paramètres > Applications > Alias d'exécution d'application.

Une fois Git et Python en place, on récupère le projet et on installe Flask (la seule
dépendance) :

```powershell
git clone https://github.com/TaysD200/auto-attacks-sim.git
cd auto-attacks-sim
python -m pip install -r requirements.txt
```

## Lancer le projet

Il faut deux terminaux qui tournent en parallèle.

Dans le premier, la cible vulnérable, c'est-à-dire l'appli qu'on attaque pour tester
sans taper sur une vraie machine :

```powershell
python test_target/vulnerable_app.py
```

Elle affiche `Running on http://127.0.0.1:5000`. Laissez-la tourner.

Dans le second, l'interface :

```powershell
python run.py
```

Elle tourne sur http://127.0.0.1:8000. Ouvrez cette adresse dans le navigateur,
saisissez `127.0.0.1`, cochez les modules et lancez l'analyse. Le rapport est écrit
dans `reports/`.

## Comment c'est organisé

La logique tient en une idée. Chaque attaque est un module qui hérite de la classe
`AttackModule` (dans `core/module_base.py`) et qui renvoie une liste de `Finding`. Le
moteur (`core/engine.py`) parcourt le dossier `modules/` et découvre tout seul les
modules présents. Du coup on n'a jamais besoin de modifier le moteur ou la GUI quand
on ajoute une attaque : il suffit de déposer un fichier dans `modules/`.

C'est aussi ce qui nous permet de bosser chacun de notre côté sans se marcher dessus,
puisqu'un module = un fichier.

```
auto-attacks-sim/
├── run.py                  point d'entrée, lance la GUI
├── requirements.txt
├── core/
│   ├── module_base.py      le contrat commun (AttackModule, Finding) — à ne pas toucher
│   ├── engine.py           orchestration + découverte des modules
│   └── report.py           génération des rapports JSON et HTML
├── modules/
│   ├── port_scanner.py     scan de ports, complet, à lire comme exemple
│   ├── brute_force.py      squelette à compléter (voir les TODO dedans)
│   ├── owasp_scanner.py    squelette
│   └── dos_stress.py       squelette
├── gui/                    interface Flask
├── test_target/            l'appli volontairement vulnérable
└── wordlists/              mots de passe pour le brute force
```

Le flux : la GUI appelle le moteur, le moteur lance les modules choisis, chaque module
renvoie ses `Finding`, et le générateur de rapport agrège tout en JSON et en HTML.

## Qui fait quoi

| Lot | Ce qu'il y a à faire | Fichiers |
|---|---|---|
| Réseau | Scan de ports (déjà en place) à étendre : détection de version, UDP | `modules/port_scanner.py` |
| Auth | Brute force / dictionnaire, + détection de l'absence de rate limiting, gestion des cookies/CSRF | `modules/brute_force.py` |
| Web / OWASP | SQLi, XSS, en-têtes, + découverte automatique des paramètres | `modules/owasp_scanner.py` |
| Résilience | DoS / test de charge, et l'enchaînement d'attaques | `modules/dos_stress.py`, `core/engine.py` |
| GUI et rapport | Interface, affichage temps réel, score de risque global, export PDF | `gui/`, `core/report.py` |
| Intégration | Tests bout-en-bout, enrichir la cible de test, rapport écrit et slides | `test_target/` |

Les deux parties les plus intéressantes techniquement (l'enchaînement et le score de
risque) sont sur les lots Résilience et GUI, autant les confier à ceux qui sont le plus
à l'aise.

## Règles Git

Pour ne pas casser le travail des autres, trois choses.

On travaille chacun sur sa branche, jamais directement sur `main` :

```powershell
git checkout main
git pull
git checkout -b owasp        # le nom de votre module
```

On ne touche pas à `core/module_base.py` ni à la signature `run(self, target, options)`.
C'est le contrat sur lequel tout le reste repose. Si quelqu'un pense qu'il faut le
changer, on en parle au groupe d'abord.

Et on passe par une Pull Request pour intégrer son travail dans `main`, avec au moins
une relecture. En bonus, l'historique Git montre qui a fait quoi, ce qui peut servir si
le prof regarde la contribution de chacun.

Un commit ressemble à ça :

```powershell
git add -A
git commit -m "owasp: découverte automatique des paramètres GET"
git push -u origin owasp
```

## Ajouter un module

Le plus simple est de lire `modules/port_scanner.py` en entier, il est commenté et sert
de modèle. Ensuite on crée son fichier dans `modules/`, on hérite de `AttackModule`, on
remplit `name` et `description`, et on écrit `run()` :

```python
from core.module_base import AttackModule, Finding, Severity

class MonModule(AttackModule):
    name = "mon_module"
    description = "Ce que fait mon attaque"

    def run(self, target: str, options: dict) -> list:
        findings = []
        # logique de l'attaque
        findings.append(Finding(
            title="Vulnérabilité trouvée",
            severity=Severity.HIGH,
            description="...",
            recommendation="...",
        ))
        return findings
```

Le module apparaît ensuite tout seul dans la GUI, il n'y a rien d'autre à brancher. Les
squelettes contiennent des commentaires `# TODO` qui disent ce qui reste à coder.

## Pour la soutenance

Pour la démo on lance la cible vulnérable et l'outil, et on montre un scan complet en
direct. Dans le rapport écrit, le plus important est d'expliquer comment chaque attaque
fonctionne techniquement (le handshake TCP pour le scan de ports, pourquoi le brute
force marche quand il n'y a pas de rate limiting, etc.), parce que c'est ça qui est
évalué, pas le fait que l'outil tourne. Idéalement chacun détaille une vulnérabilité
qu'il a implémentée.

## Note légale

L'outil ne doit servir que sur des cibles qu'on a le droit de tester : la cible fournie,
ou une machine de lab dédiée. Scanner ou attaquer un système qui ne nous appartient pas
sans autorisation est illégal. Le module DoS refuse d'ailleurs par défaut toute cible
autre que localhost.
