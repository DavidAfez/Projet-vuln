# Auto Attacks Simulation Tool

Projet 1 du module Sécurité Logicielle (ISEP, 2026-2027). Soutenance mi-janvier 2027.

L'outil prend l'IP d'une cible et lance dessus une série d'attaques pour trouver des
vulnérabilités web et réseau, puis sort un rapport. Il y a une interface web pour piloter
tout ça.

Le point à garder en tête : le sujet interdit nmap, hydra, sqlmap et compagnie. On
réimplémente les attaques nous-mêmes (sockets, requêtes HTTP, threads). C'est le but de
l'exercice, et c'est ce sur quoi on sera noté.

Deux choses nous démarquent des autres groupes, et elles sont déjà en place : un score de
risque global (une probabilité de compromission calculée à partir des failles trouvées) et
un enchaînement d'attaques, où un module réutilise ce qu'un autre a trouvé. Par exemple le
brute force casse un login, et l'outil se reconnecte avec pour tester les pages protégées
derrière.

## Installation (Windows)

On a perdu pas mal de temps sur la config au début, donc autant vous éviter les mêmes
galères.

Git, si vous ne l'avez pas :

```powershell
winget install --id Git.Git -e --source winget
```

Python :

```powershell
winget install --id Python.Python.3.12 -e --source winget
```

Après chaque installation, fermez complètement VS Code et rouvrez-le. Fermer juste l'onglet
du terminal ne suffit pas, il garde l'ancienne config et ne voit pas le nouveau programme.

Si après ça `git` ou `python` renvoie toujours "not recognized", c'est un problème de PATH
classique sous Windows. Le plus propre est de redémarrer le PC une fois, ça règle le
problème définitivement. Pour continuer sans redémarrer tout de suite, collez cette ligne
au début de chaque terminal :

```powershell
$env:Path = "$env:LOCALAPPDATA\Programs\Python\Python312;$env:LOCALAPPDATA\Programs\Python\Python312\Scripts;C:\Program Files\Git\cmd;" + $env:Path
```

Si `python` vous ouvre le Microsoft Store au lieu de lancer Python, c'est l'alias
d'exécution de Windows. La ligne ci-dessus le contourne. Sinon, désactivez-le dans
Paramètres > Applications > Alias d'exécution d'application.

Une fois Git et Python en place, on récupère le projet et on installe Flask (la seule
dépendance, tout le reste est codé à la main) :

```powershell
git clone https://github.com/TaysD200/auto-attacks-sim.git
cd auto-attacks-sim
python -m pip install -r requirements.txt
```

## Lancer le projet

Il faut deux terminaux en parallèle.

Le premier lance la cible vulnérable, VulnShop, c'est-à-dire l'appli qu'on attaque pour
tester sans taper sur une vraie machine :

```powershell
python test_target/vulnerable_app.py
```

Elle tourne sur http://127.0.0.1:5000. Laissez-la ouverte.

Le second lance l'interface :

```powershell
python run.py
```

Elle est sur http://127.0.0.1:8000. Ouvrez l'adresse dans le navigateur, saisissez
`127.0.0.1`, cochez les modules et lancez l'analyse. Le rapport part dans `reports/`.

## Comment c'est organisé

L'idée de base n'a pas changé : chaque attaque est un module qui hérite de `AttackModule`
(dans `core/module_base.py`) et renvoie une liste de `Finding`. Le moteur
(`core/engine.py`) parcourt le dossier `modules/` et découvre les modules tout seul. On
ajoute une attaque juste en déposant un fichier dans `modules/`, sans toucher au moteur ni
à la GUI.

Ce qui a été ajouté par-dessus, c'est tout un socle dans `core/` : un client HTTP maison,
un contexte partagé qui permet aux modules de se passer des infos (c'est ce qui rend
l'enchaînement possible), une base de CVE hors-ligne pour reconnaître les versions
vulnérables, un calcul de score de risque, et une taxonomie OWASP 2025 / CWE / STRIDE /
DREAD pour classer les failles.

```
auto-attacks-sim/
├── run.py                   point d'entrée, lance la GUI
├── requirements.txt
├── core/
│   ├── module_base.py       le contrat commun (AttackModule, Finding) — à ne pas toucher
│   ├── engine.py            orchestration, ordre des modules, contexte partagé, temps réel
│   ├── context.py           le contexte partagé entre modules (pour l'enchaînement)
│   ├── http.py              client HTTP maison
│   ├── webtest.py           utilitaires d'injection par paramètre + rafraîchissement CSRF
│   ├── taxonomy.py          OWASP 2025 / CWE / STRIDE / DREAD
│   ├── vulndb.py            base de CVE hors-ligne (vsFTPd, OpenSSH, Apache, PHP, jQuery...)
│   ├── risk.py              score de risque global (probabilité de compromission)
│   └── report.py            rapport JSON + HTML (jauge de score, grille OWASP, graphes STRIDE)
├── modules/
│   ├── port_scanner.py      scan TCP/UDP, détection de service/version, CVE
│   ├── web_recon.py         crawler, fingerprinting, forced browsing (.git/.env/backups)
│   ├── injection_scanner.py SQLi, XSS, injection OS, SSTI, path traversal, XXE, bypass auth
│   ├── brute_force.py       dictionnaire + CSRF/cookies, rate limiting, énumération d'users
│   ├── auth_chain.py        enchaînement : se connecte avec les identifiants trouvés
│   ├── owasp_scanner.py     IDOR, headers/CORS/TRACE, JWT, logique métier, erreurs verbeuses
│   └── dos_stress.py        flood HTTP + Slowloris, métriques (p95, ralentissement)
├── gui/                     interface Flask
├── test_target/
│   ├── vulnerable_app.py    VulnShop, la cible qui couvre l'OWASP Top 10 2025
│   └── sandbox_fs/          faux système de fichiers pour tester le path traversal
└── wordlists/               mots de passe pour le brute force
```

Le flux : la GUI appelle le moteur, le moteur lance les modules dans l'ordre en leur
passant le contexte partagé, chaque module renvoie ses `Finding`, et le rapport agrège tout
en JSON et en HTML avec le score de risque.

## Où on en est

Le moteur et les sept modules d'attaque tournent de bout en bout. Sur la cible de
démonstration, un scan complet remonte ~70 vulnérabilités et couvre 9 des 10 catégories
OWASP 2025, avec un score de risque de 100/100.

Ce qui est fait :

- Les 7 modules : scan de ports (TCP/UDP, détection de version, CVE), reconnaissance web
  (crawl + fichiers sensibles), injections (SQLi avec extraction de données, XSS, OS, SSTI,
  path traversal, XXE), OWASP config/accès (IDOR, JWT, CORS, logique métier...), brute force
  (rate limiting, énumération, cassage de hash), audit TLS/SSL, et DoS (flood + Slowloris).
- L'enchaînement d'attaques et le score de risque global.
- La GUI avec progression en temps réel (SSE), console live, filtres par gravité.
- Le rapport HTML (jauge de score, grille OWASP, graphes STRIDE/CIA) avec export PDF.
- Une suite de tests automatisés (`pytest`, 17 tests) qui vérifie chaque module contre la
  cible — notre garde-fou QA.

Ce qui reste :

- Enrichir la cible et la base de CVE au fil des besoins.
- Le rapport écrit et les slides de soutenance (chacun détaille une vulnérabilité qu'il a
  implémentée).
- Relire et durcir les cas limites de chaque module.

Pour la répartition on en parle sur le groupe, l'idée restant que chacun s'approprie un
module pour que l'historique Git montre une vraie contribution de tout le monde.

## Tester

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Les tests démarrent la cible tout seuls et vérifient que chaque module trouve bien ses
vulnérabilités.

## Règles Git

Pour ne pas casser le travail des autres, trois choses.

On travaille chacun sur sa branche, jamais directement sur `main` :

```powershell
git checkout main
git pull
git checkout -b tls-audit        # le nom de ce sur quoi vous bossez
```

On ne touche pas à `core/module_base.py` ni à la signature `run(self, target, options)`.
C'est le contrat sur lequel tout le reste repose. Si quelqu'un pense qu'il faut le changer,
on en parle au groupe d'abord.

Et on passe par une Pull Request pour intégrer son travail dans `main`, avec au moins une
relecture. L'historique Git montre qui a fait quoi, ce qui compte si le prof regarde la
contribution de chacun.

Un commit ressemble à ça :

```powershell
git add -A
git commit -m "tls: détection des certificats expirés"
git push -u origin tls-audit
```

## Ajouter un module

Le plus simple est de lire un module existant comme `modules/port_scanner.py` ou
`modules/web_recon.py`. Ensuite on crée son fichier dans `modules/`, on hérite de
`AttackModule`, on remplit `name` et `description`, et on écrit `run()` :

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

Le module apparaît ensuite tout seul dans la GUI, il n'y a rien d'autre à brancher.

## Pour la soutenance

Pour la démo on lance VulnShop et l'outil, et on montre un scan complet en direct avec le
score de risque et l'enchaînement d'attaques. Dans le rapport écrit, le plus important est
d'expliquer comment chaque attaque fonctionne techniquement (le handshake TCP pour le scan
de ports, pourquoi le brute force marche sans rate limiting, comment l'enchaînement
réutilise une session), parce que c'est ça qui est évalué, pas le fait que l'outil tourne.
Idéalement chacun détaille une vulnérabilité qu'il a implémentée.

## Note légale

L'outil ne doit servir que sur des cibles qu'on a le droit de tester : VulnShop, ou une
machine de lab dédiée. Scanner ou attaquer un système qui ne nous appartient pas sans
autorisation est illégal. Le module DoS refuse d'ailleurs par défaut toute cible autre que
localhost.
