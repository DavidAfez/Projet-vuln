# Auto Attacks Simulation Tool

Projet 1 — Module Sécurité Logicielle, ISEP 2026-2027.

Outil qui analyse automatiquement une cible (par son IP) à la recherche de
vulnérabilités web et réseau, puis produit un rapport. **Tous les modules
d'attaque sont codés from scratch** — pas de nmap, hydra, sqlmap, conformément
au sujet.

## Lancer le projet

```bash
# 1. installer la seule dépendance
pip install -r requirements.txt

# 2. (dans un terminal) lancer la cible de test vulnérable
python test_target/vulnerable_app.py      # écoute sur 127.0.0.1:5000

# 3. (dans un autre terminal) lancer la GUI
python run.py                             # ouvre http://127.0.0.1:8000
```

Dans la GUI : saisir `127.0.0.1`, cocher les modules, lancer. Le rapport HTML/JSON
est généré dans `reports/`.

## Architecture

```
          ┌─────────────┐
          │   GUI Flask  │  gui/  -> saisie cible + choix modules + affichage
          └──────┬──────┘
                 │ appelle
          ┌──────▼──────┐
          │    Engine    │  core/engine.py -> découvre et exécute les modules
          └──────┬──────┘
         exécute │ chacun
   ┌─────────────┼─────────────┬─────────────┐
   ▼             ▼             ▼             ▼
port_scanner  brute_force  owasp_scanner  dos_stress   modules/ (1 fichier = 1 attaque)
   │             │             │             │
   └─────────────┴──────┬──────┴─────────────┘
                 renvoient des Finding
                        │
                 ┌──────▼──────┐
                 │   Report     │  core/report.py -> JSON + HTML
                 └─────────────┘
```

**Le principe clé :** chaque module hérite de `AttackModule` (dans
`core/module_base.py`) et renvoie une liste de `Finding`. Le moteur découvre
tout seul n'importe quel module ajouté dans `modules/`. Résultat : on peut se
répartir les modules sans conflit, et en ajouter un ne demande aucune
modification du moteur ou de la GUI.

Pour créer un module : copier `modules/port_scanner.py` (le seul entièrement
fonctionnel, à lire en premier), changer `name`/`description`, réécrire `run()`.

## Répartition proposée (équipe de 5-6)

| Lot | Fichier | Statut | Travail |
|---|---|---|---|
| **Port scanner** | `modules/port_scanner.py` | ✅ fait (référence) | Étendre : détection de version, UDP |
| **Brute force** | `modules/brute_force.py` | 🟡 squelette | Gérer CSRF/cookies, détecter l'absence de rate limiting |
| **OWASP** | `modules/owasp_scanner.py` | 🟡 squelette | Découverte auto des paramètres, + de tests du Top 10 |
| **DoS / stress** | `modules/dos_stress.py` | 🟡 squelette | Métriques fines, graphe de latence |
| **GUI + rapport** | `gui/`, `core/report.py` | 🟡 base | Temps réel (barre de progression), export PDF |
| **Moteur + cible de test** | `core/engine.py`, `test_target/` | ✅ base | Enrichir l'app vulnérable, options par module dans la GUI |

Chacun bosse sur son fichier → peu de conflits Git. Les `# TODO` dans les
squelettes listent ce qui reste à coder.

## Pour la soutenance (mi-janvier 2027)

- **Démo** : lancer l'app vulnérable + l'outil, montrer un scan complet en live.
- **Rapport** : expliquer *comment* chaque attaque marche techniquement
  (le handshake TCP pour le scan, pourquoi le brute force fonctionne sans
  rate limiting, etc.) — c'est ça qui est évalué, pas juste "ça marche".
- **Présentation** : archi + répartition + une vulnérabilité détaillée par personne.

## ⚠️ Cadre légal

Cet outil ne doit être utilisé que sur des cibles que vous êtes **autorisé** à
tester (la cible de test fournie, ou une machine de lab dédiée). Scanner ou
attaquer un système tiers sans autorisation est illégal. Le module DoS refuse
par défaut toute cible autre que localhost.
