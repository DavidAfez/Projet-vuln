# Dossier technique — Auto Attacks Simulation

Projet 1, module Sécurité Logicielle (ISEP 2026-2027).

Ce document explique **comment chaque attaque fonctionne techniquement** et comment
elle est implémentée dans l'outil, sans aucun outil externe (ni nmap, ni hydra, ni
sqlmap) : tout est réécrit avec la bibliothèque standard de Python (`socket`,
`http.client`, `ssl`, `threading`, `sqlite3`). C'est le cœur de ce qui est évalué.

Pour chaque vulnérabilité, l'outil associe automatiquement : la catégorie **OWASP Top 10
2025**, l'identifiant **CWE** (MITRE), la lettre **STRIDE**, l'impact **CIA**, un score
**CVSS** indicatif et une recommandation (voir `core/taxonomy.py`).

---

## 0. Architecture en une page

```
GUI (Flask + SSE)  ──►  Engine  ──►  Modules (un fichier = une attaque)
                          │              │ renvoient des Finding
                          │              ▼
                          └──►  ScanContext  (mémoire partagée entre modules)
                                     │
                          Report (JSON + HTML + score de risque)
```

- **Découverte automatique** (`core/engine.py`) : le moteur parcourt `modules/`,
  importe chaque fichier et enregistre toute classe qui hérite de `AttackModule`.
  Ajouter une attaque = déposer un fichier. Rien d'autre à brancher.
- **Ordonnancement** : chaque module a un `order`. On exécute dans l'ordre
  reconnaissance → exploitation → post-exploitation → DoS, pour que les modules
  amont alimentent les modules aval.
- **Contexte partagé** (`core/context.py`) : c'est ce qui rend l'**enchaînement**
  possible (voir §9). Ports ouverts, applications web, pages crawlées, identifiants
  trouvés y sont déposés et relus.

---

## 1. Scan de ports TCP — le handshake à la main

**Principe.** TCP établit une connexion par un *three-way handshake* :
`SYN → SYN/ACK → ACK`. Un port n'accepte le handshake que si un service écoute.
On n'a donc pas besoin de nmap : un simple `socket.connect_ex` suffit.

| Résultat de `connect_ex` | Interprétation |
|---|---|
| `0` | connexion acceptée → **port ouvert** |
| `ECONNREFUSED` | le serveur répond RST → **port fermé** |
| timeout | le paquet est avalé → **port filtré** (pare-feu) |

**Implémentation** (`modules/port_scanner.py`) : un `ThreadPoolExecutor` lance des
centaines de connexions en parallèle. Ouvrir un socket, c'est surtout de l'attente
(I/O), donc les threads sont efficaces ici (pas de GIL bloquant).

**Détection de version (*banner grabbing*).** Beaucoup de services s'annoncent dès la
connexion (SSH, FTP, SMTP envoient une bannière). Sinon on envoie une sonde
(`HEAD / HTTP/1.0`, puis `PING` pour Redis) et la réponse trahit le protocole et la
version. La version est comparée à une base de CVE embarquée (`core/vulndb.py`) :
vsFTPd 2.3.4 → CVE-2011-2523, Apache 2.4.49 → CVE-2021-41773, etc.

**UDP.** Pas de handshake : on envoie un datagramme *sonde* valide pour le service
(requête DNS, SNMP, NTP…). Une réponse = ouvert ; un ICMP *port unreachable*
(remonté en `ConnectionResetError`/`ECONNREFUSED`) = fermé ; rien = *ouvert|filtré*.

---

## 2. Reconnaissance web — on ne peut attaquer que ce qu'on connaît

`modules/web_recon.py`. Trois étapes :

1. **Fingerprinting** : en-têtes `Server`, `X-Powered-By`, scripts JS et leurs
   versions → base de CVE. On construit un mini-SBOM (inventaire des composants),
   exactement ce que demande OWASP A03 (Software Supply Chain).
2. **Crawl** (`core/context.py`, `crawl()`) : parcours en largeur des pages du même
   hôte avec un parseur HTML de la stdlib (`html.parser`, pas de BeautifulSoup). On
   collecte pages, **formulaires**, **paramètres GET**, commentaires, scripts, plus
   `robots.txt` et `sitemap.xml` (souvent une mine de chemins « cachés »). Tout est
   stocké dans le contexte → les modules d'injection testent ces paramètres réels,
   plus de cible codée en dur.
3. **Forced browsing** : équivalent maison de `dirb`/`gobuster`. On teste une liste
   de chemins sensibles (`wordlists/web_paths.txt` : `.git/`, `.env`, sauvegardes,
   `/debug`, consoles…), avec détection des *soft 404* (comparaison à la réponse d'un
   chemin volontairement inexistant).

---

## 3. Injection SQL (A05) — sans sqlmap

`modules/injection_scanner.py`. Pour chaque paramètre découvert, cinq techniques du
cours, de la plus simple à la plus puissante :

1. **Error-based** : on injecte une apostrophe `'`. Si la requête était construite par
   concaténation, la syntaxe SQL casse et le SGBD renvoie son message d'erreur
   (`unrecognized token`, `SQL syntax…`). C'est le cas 2 du cours.
2. **Boolean-based** : on compare `… AND 1=1` (page normale) et `… AND 1=2` (page
   différente). Si les deux diffèrent, la condition est **exécutée par la base**.
3. **UNION-based + extraction** : on détermine le nombre de colonnes puis on injecte
   `UNION SELECT` pour **sortir de vraies données** : version du SGBD, liste des
   tables, puis le dump `utilisateur:hash` de la table `users`. L'outil fournit ainsi
   une *preuve* d'exploitation, pas juste une suspicion.
   *Anti-faux-positif* : le marqueur est reconstruit **par le SGBD** (`'ab'||'cd'`
   → `abcd`). Si l'appli se contente de réafficher le payload, on lit `ab'||'cd`,
   jamais `abcd` → pas de faux positif.
4. **Time-based** : `SLEEP(3)` / `pg_sleep(3)` / `WAITFOR DELAY`. Si la réponse est
   retardée (confirmée deux fois), l'injection est aveugle mais réelle.
5. **Contournement d'authentification** : `admin' -- ` commente la vérification du
   mot de passe. C'est le cas 3 du cours :
   `SELECT * FROM users WHERE user='admin' -- ' AND password='…'`.

**Mitigation** (rappelée dans chaque finding) : requêtes paramétrées (*prepared
statements*), jamais de concaténation.

---

## 4. XSS (A05) — réfléchi, stocké

On injecte un marqueur aléatoire dans une balise `<script>` / un attribut
`onerror=`. Si la charge **revient telle quelle** dans le HTML (non encodée), le
navigateur l'exécuterait : c'est un **XSS réfléchi**. Si elle revient aussi en
rechargeant la page (ex. livre d'or), elle est persistée côté serveur : **XSS
stocké**, qui touche tous les visiteurs. Mitigation : encodage contextuel des
sorties, CSP, cookies `HttpOnly`.

---

## 5. Autres injections

- **Injection de commande OS** : on teste des séparateurs shell (`;`, `|`, `&&`,
  `` ` ``, `$()`) suivis de `echo MARQUEUR`. Si le marqueur apparaît **sans** le
  `echo`, le shell a exécuté notre commande. On confirme avec `id`.
- **SSTI** (template côté serveur) : `{{7*191}}`. Si la page affiche `1337`, le moteur
  de template a évalué l'expression → sur Jinja2/Twig, cela mène à l'exécution de
  code. On lit `{{config}}` pour prouver la fuite de secrets.
- **Path traversal / LFI** : `../../../../etc/passwd`. Si la réponse contient
  `root:x:0:0`, on lit des fichiers hors du dossier prévu.
- **XXE** (A02) : on envoie un XML avec une entité externe
  `<!ENTITY xxe SYSTEM "file:///etc/passwd">`. Si le parseur résout l'entité, le
  contenu du fichier revient dans la réponse.

---

## 6. Contrôle d'accès (A01) & configuration (A02)

`modules/owasp_scanner.py` :

- **IDOR** : on incrémente un identifiant (`/api/users/1`, `/2`, `/3`). Si on obtient
  les données d'autres comptes sans contrôle, c'est une *Insecure Direct Object
  Reference*.
- **Méthodes HTTP** : `PUT`/`DELETE` acceptées sans authentification sur une
  ressource API.
- **Élévation de privilèges par cookie** : on pose `role=admin` (cookie contrôlé par
  le client) et on retente une page admin. Si l'accès passe, le serveur fait confiance
  à une donnée côté client.
- **Open redirect / SSRF** : `?url=//evil` (redirection non filtrée) ;
  `?url=http://169.254.169.254/…` (le serveur va chercher une URL interne → fuite des
  identifiants cloud).
- **En-têtes de sécurité** manquants, **CORS** qui reflète l'`Origin`, méthode
  **TRACE**, **erreur verbeuse** (trace d'exécution renvoyée au client).

---

## 7. Authentification (A07) — brute force sans hydra

`modules/brute_force.py`. On envoie nous-mêmes les POST de login. Au-delà de trouver
un mot de passe faible, l'outil détecte **ce qui rend l'attaque possible** (ce que le
cours valorise) :

- **Absence de rate limiting** : 15 tentatives d'affilée sans blocage ni CAPTCHA.
- **Énumération d'utilisateurs** : réponse différente entre « utilisateur inconnu » et
  « mauvais mot de passe » (on isole la phrase d'erreur pour éviter les faux
  positifs). Un attaquant dresse la liste des comptes valides avant de brute-forcer.
- **Gestion CSRF/cookies** : on recharge la page pour récupérer un jeton frais avant
  chaque envoi, comme un vrai navigateur.
- **Cassage de hash hors ligne** : si une SQLi a extrait un dump MD5, on recalcule le
  MD5 de chaque mot de passe de la wordlist (table arc-en-ciel maison, façon
  john/hashcat) et on retrouve les mots de passe en clair → preuve que le MD5 non salé
  est inadéquat (A04).

---

## 8. TLS/SSL (A04) & DoS (A06)

- **Audit TLS** (`modules/tls_audit.py`) : on parle TLS avec le module `ssl`. On force
  tour à tour SSLv3/TLS 1.0/1.1/1.2/1.3 : accepter une version < 1.2 est une faiblesse
  (POODLE, BEAST). On inspecte le certificat (expiration, auto-signé, nom non
  correspondant) et la suite de chiffrement négociée (RC4/DES/MD5 = faible).
- **DoS** (`modules/dos_stress.py`, lab uniquement, garde-fou localhost) :
  - *Flood HTTP* : rafale de requêtes concurrentes ; on mesure le ralentissement
    (moyenne, p95) et le taux d'échec par rapport au repos.
  - *Slowloris* : on ouvre des connexions et on envoie les en-têtes **un octet à la
    fois, très lentement, sans finir la requête**. Un serveur à modèle thread/connexion
    voit son pool saturé avec très peu de trafic. On mesure si un client normal reste
    servi pendant l'attaque. Les sockets sont refermés proprement à la fin.

---

## 9. Les deux atouts : enchaînement & score de risque

**Enchaînement** (`modules/auth_chain.py`). Une faille seule est une chose ; une faille
qui en débloque une autre est un vrai scénario (*kill chain*). `auth_chain` s'exécute
en dernier et **réutilise** ce que les autres ont déposé dans le contexte :

```
brute_force / injection  →  identifiants ou cookies valides
        →  auth_chain SE CONNECTE
        →  explore la zone protégée (nouvelle surface : /admin, IDOR authentifié…)
        →  confirme la session prédictible (base64 du nom d'utilisateur)
```

C'est la chaîne reconnaissance → accès initial → mouvement latéral / élévation.

**Score de risque global** (`core/risk.py`). Chaque faille *i* a une probabilité
`p_i` de mener à une compromission (dérivée du CVSS). En supposant l'indépendance, la
probabilité qu'**au moins une** soit exploitée vaut :

```
P = 1 − Π (1 − p_i)        Score = 100 × P
```

Avant le calcul, les failles sont **regroupées par cause racine** (`vuln_id`) et on
garde le `p_i` maximal de chaque groupe : un en-tête manquant sur 20 pages est *une*
erreur de configuration, pas 20. Sans ce regroupement, le score mesurerait la taille du
site au lieu de son niveau de risque (testé dans `tests/test_unit.py`).

Propriétés voulues : une seule faille critique fait bondir le score ; empiler des
failles mineures augmente le score mais avec rendement décroissant (10 en-têtes
manquants ≠ 1 injection SQL) ; le score reste borné [0 ; 100]. On en déduit une note
A→E. Le rapport agrège aussi par OWASP, STRIDE et CIA.

---

## 10. Pourquoi « sans outils externes » est tenu

| Besoin | Outil interdit | Ce qu'on utilise à la place |
|---|---|---|
| Scan de ports | nmap | `socket` + threads |
| Requêtes HTTP | requests | `http.client` (client maison, `core/http.py`) |
| Brute force | hydra | POST construits à la main + gestion CSRF/cookies |
| Injection SQL | sqlmap | payloads + analyse de réponse maison |
| Découverte de contenu | dirb/gobuster | forced browsing maison + soft-404 |
| Audit TLS | sslscan/testssl | module `ssl` de la stdlib |

Seule dépendance externe : **Flask**, et uniquement pour la GUI et la cible de test,
pas pour les attaques.

---

## 11. Sécurité du poste de test

La cible `VulnShop` simule les vulnérabilités dangereuses pour la machine hôte
(injection de commande, SSTI, XXE, SSRF, path traversal) : **aucune commande n'est
réellement exécutée** et **aucun fichier réel n'est lu** — tout passe par un faux
système de fichiers (`test_target/sandbox_fs/`). Le module DoS refuse par défaut toute
cible non-localhost. L'outil ne doit servir que sur des cibles autorisées.
