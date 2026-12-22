# Constructions cryptographiques des codes LARACRYPT

**Version 1 - Phase 1 du développement.** Ce document décrit rigoureusement
la manière dont les trois cryptosystèmes expérimentaux de LARACRYPT -
RSA, ElGamal et le sac à dos de Merkle-Hellman - servent à produire et à
vérifier un code d'authentification à six chiffres renouvelé toutes les
30 secondes. Il est destiné à servir de base à la rédaction de l'article
scientifique du projet.

> **Avertissement.** LARACRYPT est une application **expérimentale et
> pédagogique**. Les paramètres choisis (RSA 512 bits, ElGamal 384 bits,
> sac à dos 32 éléments) sont volontairement réduits pour rester rapides
> sur téléphone. Ils ne atteignent pas les niveaux de sécurité recommandés
> aujourd'hui (RSA ≥ 2048 bits) et le sac à dos de Merkle-Hellman est
> **rendu vulnérable par l'attaque de Shamir (1982)** : il ne doit jamais protéger un compte réel.
> Pour un usage de production, HOTP/TOTP (RFC 4226/6238) avec HMAC-SHA1/256
> reste la référence.

---

## 1. Notations communes

| Notation | Signification |
|---|---|
| `t` | compteur de fenêtre : `t = ⌊horodatage / 30⌋` |
| `H` | SHA-256 (`hashlib.sha256`) |
| `‖` | concaténation d'octets |
| `C` | code affiché à six chiffres |
| `P` | preuve cryptographique produite à la génération |

### 1.1 Le compteur temporel

Le seul élément variable partagé entre générateur et vérificateur est le
compteur `t`, codé sur **8 octets gros-boutiste** :

```
t = ⌊timestamp / 30⌋          (division entière, epoch Unix)
m = t codé sur 8 octets       (big-endian, struct ">Q")
```

C'est l'équivalent du « moving factor » de HOTP (RFC 4226), en base 30
secondes comme TOTP. Deux appareils dont les horloges diffèrent de moins
d'une fenêtre produisent le même `t`, donc le même code.

### 1.2 La réduction modulaire vers six chiffres

Après la transformation cryptographique, le résultat numérique `R` est
réduit par :

```
C = R mod 10⁶         (affiché avec zéros de tête : str(C).zfill(6))
```

**Limite connue.** Une réduction modulo 10⁶ n'est pas uniforme si
`R` dépasse 10⁶ : les valeurs `0 .. R mod 10⁶ - 1` sont légèrement
surreprésentées. Avec des modules cryptographiques de plusieurs centaines
de bits, le biais est de l'ordre de 10⁻¹² et négligeable face aux 10⁶
valeurs possibles du code.

### 1.3 Preuve et vérification indépendante

Chaque génération produit, outre le code, une **preuve** `P` : la
signature RSA, la signature ElGamal ou le chiffré Merkle-Hellman du
compteur. Le vérificateur (`mobile/verifier.py`) ne recalcule jamais le
code avec la clé privée : il contrôle `P` par la **voie publique** de
chaque cryptosystème (vérification de signature ou déchiffrement), puis
vérifie que le code soumis est bien la réduction de `P`. C'est la
distinction fondamentale entre :

- **génération** (flux B, `otp_engine.generate_otp`) - utilise la clé
  privée, produit code + preuve ;
- **vérification** (flux indépendant, `verifier.verify_proof`) -
  n'utilise que la voie publique et la preuve, ne « devine » pas le code.

### 1.4 Fraîcheur et anti-rejeu

Le vérificateur accepte une dérive d'horloge de **±1 fenêtre** : le
compteur revendiqué `t'` doit vérifier `|t' − t_verif| ≤ 1`, sinon le code
est refusé avec le motif `EXPIRED`. Si l'application tient un journal des
compteurs déjà consommés (paramètre `used_counters`), un compteur déjà
vu est refusé avec le motif `REPLAYED`. Les constructions étant
déterministes par fenêtre, ce journal est le seul moyen de détecter un
rejeu dans la fenêtre courante - limite commune à HOTP/TOTP.

---

## 2. Moteur RSA

### 2.1 Paramètres et clés

| Paramètre | Rôle | Taille (LARACRYPT) |
|---|---|---|
| `p, q` | nombres premiers distincts | 256 bits chacun |
| `n = p·q` | module public | 512 bits |
| `e = 65537` | exposant public | 17 bits |
| `d = e⁻¹ mod λ(n)` | exposant privé | ~512 bits |

Génération : `shared/crypto/rsa.py::generate_keypair(bits=512)` avec test
de primalité de Miller-Rabin (40 rounds).

### 2.2 Construction du code

Le code RSA est la **signature déterministe du compteur** :

```
h = H(m)                       (m = t sur 8 octets)
P = h^d mod n                  (signature RSA PKCS-like simplifiée)
C = P mod 10⁶
```

**Pourquoi la signature plutôt que le chiffrement ?** Le chiffrement RSA
d'un message choisi (`m^e mod n`) est calculable par n'importe qui avec
la clé publique : il n'authentifie rien. La signature, qui exige `d`,
prouve que le porteur de la clé privée a validé la fenêtre `t`. C'est le
même raisonnement qui fonde les OTP à base de HMAC : seule l'entité qui
détient le secret peut produire la valeur.

**Condition de validité.** Il faut `n > H(m)` (sinon la signature ne
retrouve pas le condensé) : d'où l'exigence `n ≥ 256 bits` dans
`validate_keys`, qui teste de plus que `s^e ≡ H(m) (mod n)` sur un
témoin fixe.

### 2.3 Vérification indépendante

Le vérificateur reçoit `(P, C, t')` et la clé publique `(n, e)` seulement :

1. **Contrôle de signature :** `P^e mod n == H(m')` avec `m' = t'` codé
   sur 8 octets. Si faux → `INVALID_PROOF`.
2. **Contrôle du code :** `C == P mod 10⁶`. Si faux → `CODE_MISMATCH`.
3. **Contrôle de fraîcheur :** `|t' − t_verif| ≤ 1`, sinon `EXPIRED`.

La vérification n'utilise **jamais** `d` : une entité ne connaissant que
`(n, e)` peut valider un couple (code, preuve) sans pouvoir en produire
un pour une fenêtre future. C'est exactement la séparation
générateur / vérificateur exigée du projet.

### 2.4 Limites de sécurité

- RSA 512 bits se factorise en heures sur du matériel modeste (record
  public : RSA-250, 829 bits, 2019). Le choix 512 bits est pédagogique.
- La signature « texte clair » (`h^d mod n`) n'est pas un schéma
  standardisé (PKCS#1 v1.5 ou PSS) : elle est vulnérable à des attaques
  de structure dans un contexte général, ici neutralisé parce que le
  message signé est un compteur de 8 octets fixe.
- La réduction `mod 10⁶` publie 20 bits de la signature (voir §1.2).

---

## 3. Moteur ElGamal

### 3.1 Paramètres et clés

| Paramètre | Rôle | Taille (LARACRYPT) |
|---|---|---|
| `q` | premier | 191 bits |
| `p = 2q + 1` | premier sûr, module | 192 bits |
| `g` | générateur du sous-groupe d'ordre `q` | - |
| `x ∈ ]1, q[` | clé privée | - |
| `y = g^x mod p` | clé publique | - |

Génération : `shared/crypto/elgamal.py::generate_keypair(bits=384)` (p
sur 384 bits → q sur 383 bits ; l'important est la structure premier sûr).
`validate_keys` impose `p = 2q + 1` et `y = g^x mod p`.

### 3.2 Construction du code

Le code ElGamal est une **signature d'ElGamal à aléa déterministe**
(l'aléa `k` est dérivé du compteur au lieu d'être tiré au sort -
principe de RFC 6979 appliqué à ElGamal) :

```
h = H(m) mod (p − 1)                        (condensé du compteur)

k : pour nonce = 0, 1, 2, …
      k = H("k" ‖ m ‖ nonce) mod (p − 2) + 1
      jusqu'à gcd(k, p − 1) = 1             (k inversible mod p − 1)

r = g^k mod p
s = (h − x·r) · k⁻¹  mod (p − 1)
P = (r, s)
C = (r + s) mod 10⁶
```

**Pourquoi un `k` déterministe ?** Dans ElGamal, réutiliser le même `k`
pour deux messages différents révèle la clé privée (`x = (h₁ − h₂) /
(s₂ − s₁)·… `). En dérivant `k` de `H("k" ‖ m ‖ nonce)`, chaque fenêtre
obtient un `k` différent et reproductible : les deux appareils
retrouvent la même signature sans échange, et la fuite par réutilisation
est impossible tant que SHA-256 reste injectif en pratique.

### 3.3 Vérification indépendante

Le vérificateur reçoit `(P = (r, s), C, t')` et la clé publique
`(p, q, g, y)` seulement :

1. **Contrôle de signature :** l'équation d'ElGamal
   `g^h ≡ y^r · r^s (mod p)` avec `h = H(m') mod (p − 1)`.
   Si faux → `INVALID_PROOF`.
2. **Contrôle du code :** `C == (r + s) mod 10⁶`.
3. **Contrôle de fraîcheur et anti-rejeu :** comme au §1.4.

La vérification n'utilise ni `x` ni `k` : elle repose uniquement sur le
logarithme discret que la signature rend vérifiable publiquement.

### 3.4 Limites de sécurité

- ElGamal 384 bits est très en dessous des 2048+ bits recommandés ; le
  logarithme discret modulo 384 bits est à la portée d'un attaquant
  sérieux.
- La réduction `(r + s) mod 10⁶` publie de l'information sur `(r, s)` ;
  avec des modules de taille réelle l'entropie perdue resterait
  marginale, mais ce point doit figurer dans l'article.
- Le même schéma d'aléa déterministe doit absolument être conservé si
  les paramètres sont un jour agrandis.

---

## 4. Moteur Sac à dos (Merkle-Hellman)

### 4.1 Paramètres et clés

| Paramètre | Rôle | Taille (LARACRYPT) |
|---|---|---|
| `w` | suite supercroissante : `w[i] > Σ w[0..i−1]` | 32 éléments |
| `q` | premier, `q > Σ w` | ~560 bits |
| `r` | inversible mod `q` (`gcd(r, q) = 1`) | - |
| `b[i] = r·w[i] mod q` | clé publique (sac à dos dur) | 32 éléments |

Génération : `shared/crypto/knapsack.py::generate_keypair(length=32,
growth_bits=16)`. `validate_keys` impose la supercroissance stricte de
`w`, `q > Σ w`, `gcd(r, q) = 1` et `b = r·w mod q`.

### 4.2 Construction du code

Le sac à dos de Merkle-Hellman n'a pas de mécanisme de signature : on
utilise donc le **chiffrement du compteur** comme preuve. C'est
cohérent ici parce que le message est public (`t` est connu de tous) :
ce que la preuve démontre, c'est que le porteur des paramètres privés
`(w, q, r)` a transformé les bits de `t` - seul lui peut produire un
chiffré dont le déchiffrement redonne exactement ces bits.

```
b₁ … b₃₂ = les 32 bits de t, poids fort en tête
P = Σ bᵢ · b_pub[i]           (somme de sous-ensemble sur la clé publique)
C = P mod 10⁶
```

Comme `t < 2³²` et que la suite supercroissante de 32 éléments tient sur
32·(16+1) ≈ 545 bits, le chiffré `P` encode bien les 32 bits.

### 4.3 Vérification indépendante

Le vérificateur reçoit `(P, C, t')` et les paramètres **privés** `(w, q, r)`
- dans la simulation LARACRYPT, le « serveur » est le même téléphone et
détient les paramètres du compte ; l'important est qu'il ne réexécute
pas le chiffrement :

1. **Déchiffrement :** `P' = P · r⁻¹ mod q` (récupère la somme de
   sous-ensemble sur `w`), puis résolution **gloutonne** de la suite
   supercroissante : pour `i` de 31 à 0, si `P' ≥ w[i]` alors bit `i = 1`
   et `P' -= w[i]`, sinon bit `i = 0`. À la fin, `P'` doit valoir 0.
2. **Contrôle des bits :** les bits retrouvés doivent égaler les bits de
   `t'`. Si différent → `INVALID_PROOF`.
3. **Contrôle du code :** `C == P mod 10⁶`.
4. **Fraîcheur et anti-rejeu :** comme au §1.4.

La voie de vérification (déchiffrement + résolution gloutonne) est
mathématiquement distincte de la voie de génération (somme de
sous-ensemble sur `b`) : elle ne refait pas le même calcul.

### 4.4 Limites de sécurité

- **Le sac à dos de Merkle-Hellman est historiquement vulnérable** : l'attaque de Shamir
  (1982, brisure polynomiale sur le modulo réduit) et les attaques par
  réduction de réseau de type LLL (Lenstra–Lenstra–Lovász, 1982)
  retrouvent la clé privée à partir de la clé publique. Aucune variante
  simple de sac à dos n'est considérée sûre aujourd'hui.
- **Indice de densité.** La densité du sac à dos est
  `d = n / max(log₂ b[i]) ≈ 32 / 545 ≈ 0.06`. Les attaques LLL sont
  efficaces pour `d < 0.9408` ; notre construction est donc très loin de
  la zone (déjà fragile) des densités hautes. Ce paramètre doit être
  mentionné explicitement dans l'article scientifique.
- Dans LARACRYPT, ce moteur sert uniquement à illustrer qu'un
  cryptosystème à clé publique de structure différente (problème de
  somme de sous-ensemble, NP-complet) peut s'insérer dans le même
  cadre génération / preuve / vérification que RSA et ElGamal.

---

## 5. Tableau récapitulatif

| | RSA | ElGamal | Merkle-Hellman |
|---|---|---|---|
| Nature | signature | signature | chiffrement |
| Preuve `P` | `H(m)^d mod n` | `(r, s)`, `k` déterministe | `Σ bᵢ·b_pub[i]` |
| Code `C` | `P mod 10⁶` | `(r+s) mod 10⁶` | `P mod 10⁶` |
| Vérification | `P^e ≡ H(m) (mod n)` | `g^h ≡ y^r·r^s (mod p)` | déchiffrement `r⁻¹` + glouton |
| Clé du vérificateur | `(n, e)` | `(p, q, g, y)` | `(w, q, r)` (simulation) |
| Clé de génération | `d` | `x` (et `k` dérivé) | `(w, q, r)` |
| Statut | périmètre expérimental (512 bits) | périmètre expérimental (384 bits) | **historiquement vulnérable (Shamir 1982)** - pédagogique |

## 6. Limites communes à déclarer dans l'article

1. **Six chiffres = 20 bits d'entropie maximale** : 10⁶ combinaisons,
   épuisables en ligne en quelques secondes. Le facteur limitant d'un
   vrai système est le taux de tentatives ; ici il n'y a pas de limiteur
   en ligne, ce qui est acceptable seulement parce que la vérification
   est locale et simulée.
2. **Réduction modulaire** : biais marginal (§1.2), à documenter.
3. **Déterminisme par fenêtre** : le même code vaut pendant 30 s sur
   tous les canaux ; l'anti-rejeu exige un journal des compteurs (§1.4).
4. **Horloge locale** : la génération dépend de l'horloge du téléphone ;
   une horloge fausse décale `t`. L'application doit avertir
   l'utilisateur (prévu au §16 du cahier des charges).
5. **Paramètres réduits** : 512/384 bits et sac à dos historiquement vulnérable - le projet
   démontre une *architecture* (génération ≠ vérification, preuve
   vérifiable publiquement), pas une sécurité de production.
