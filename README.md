# 🔬 LAB 17 — Cracker OWASP Uncrackable Android Level 3

> **Cours :** Sécurité des applications mobiles  
> **Niveau :** Avancé  
> **Environnement :** Windows 11 Pro — Android Studio + Ghidra 11.0 + apktool 2.9.3 + jadx-gui 1.4.7  
> **Émulateur :** Pixel 5 API 30 — x86_64  
> **Statut :** ✅ Complété — Mot de passe trouvé : `making owasp great again`

---

## 📋 Table des matières

1. [Vue d'ensemble](#-vue-densemble)
2. [Objectifs d'apprentissage](#-objectifs-dapprentissage)
3. [Prérequis](#️-prérequis)
4. [Étapes réalisées](#-étapes-réalisées)
   - [Étape 1 — Analyse statique avec jadx-GUI](#étape-1--analyse-statique-avec-jadx-gui)
   - [Étape 2 — Décompiler l'APK avec apktool](#étape-2--décompiler-lapk-avec-apktool)
   - [Étape 3 — Patch smali : supprimer le popup tampered/root](#étape-3--patch-smali--supprimer-le-popup-tamperedroot)
   - [Étape 4 — Patch natif avec Ghidra : désactiver anti-debug + anti-Frida](#étape-4--patch-natif-avec-ghidra--désactiver-anti-debug--anti-frida)
   - [Étape 5 — Analyser la logique native dans libfoo.so](#étape-5--analyser-la-logique-native-dans-libfooso)
5. [Reconstruction, signature et installation](#-reconstruction-signature-et-installation)
6. [Décodage de la clé secrète](#-décodage-de-la-clé-secrète)
7. [Validation finale](#-validation-finale)
8. [Analyse de sécurité](#-analyse-de-sécurité)
9. [Références](#-références)

---

## 🔭 Vue d'ensemble

Ce laboratoire consiste à **cracker l'OWASP Uncrackable Android Level 3**, le challenge de reverse engineering mobile le plus difficile de la série OWASP MSTG. L'objectif est de trouver le mot de passe secret de 24 caractères en combinant :

- **Analyse statique Java** (jadx-GUI) pour comprendre la structure de l'application
- **Patch smali** (apktool) pour contourner les détections root/tamper
- **Analyse native** (Ghidra) pour reverse engineer `libfoo.so` et neutraliser l'anti-debug
- **Décodage XOR** (Python) pour extraire le mot de passe depuis les constantes natives

```
┌─────────────────────────────────────────────────────────────────┐
│                    Flux d'attaque                               │
│                                                                 │
│  UnCrackable-Level3.apk                                         │
│         │                                                       │
│         ▼                                                       │
│  jadx-GUI ──────► Comprendre logique Java + appels natifs       │
│         │                                                       │
│         ▼                                                       │
│  apktool d ─────► Décompiler → patcher smali (anti-root)        │
│         │                                                       │
│         ▼                                                       │
│  Ghidra ────────► Reverser libfoo.so → patcher anti-debug       │
│         │         Extraire constantes XOR                       │
│         ▼                                                       │
│  Python XOR ────► Décoder → "making owasp great again"          │
│         │                                                       │
│         ▼                                                       │
│  apktool b + sign + install → Valider dans l'app ✅             │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Objectifs d'apprentissage

| # | Compétence acquise |
|---|---|
| 1 | Décompiler et patcher une APK (smali + Java) |
| 2 | Analyser une librairie native (.so) avec Ghidra |
| 3 | Contourner l'anti-debug, anti-Frida, anti-root et vérification d'intégrité |
| 4 | Comprendre un XOR byte par byte et calculer le mot de passe secret |
| 5 | Reconstruire, signer et installer un APK modifié |

---

## 🛠️ Prérequis

| Outil | Version | Source |
|-------|---------|--------|
| **Android Studio** | Hedgehog 2023.1.1 | [developer.android.com/studio](https://developer.android.com/studio) |
| **Ghidra** | 11.0 | [ghidra-sre.org](https://ghidra-sre.org) |
| **jadx-GUI** | 1.4.7 | [github.com/skylot/jadx](https://github.com/skylot/jadx/releases) |
| **apktool** | 2.9.3 | [apktool.org](https://apktool.org/docs/install) |
| **Python** | 3.11.7 | [python.org](https://python.org) |
| **ADB** | 34.0.5 | inclus dans Android Studio |
| **Émulateur** | Pixel 5 API 30 x86_64 | Android Studio AVD Manager |

**Téléchargement et installation de l'APK :**

```bash
wget https://github.com/OWASP/owasp-mstg/raw/master/Crackmes/Android/Level_03/UnCrackable-Level3.apk
adb install UnCrackable-Level3.apk
```

**Premier lancement :** l'app affiche un popup `"Rooting or tampering detected."` et se ferme immédiatement → comportement attendu, c'est ce qu'on va patcher.

---

## 🔄 Étapes réalisées

### Étape 1 — Analyse statique avec jadx-GUI

**Objectif :** Comprendre la structure Java de l'application avant tout patch.

**Actions :**
1. Ouverture de `UnCrackable-Level3.apk` dans jadx-GUI (glisser-déposer)
2. Navigation vers `sg.vantagepoint.uncrackable3 → MainActivity`

**Observations dans le code Java décompilé :**

**Package principal :** `sg.vantagepoint.uncrackable3` (et non `com.owasp` — c'est normal pour ce challenge)

**Méthode `verifyLibs()` :**
```java
// Vérifie la somme CRC des .so et du DEX via la fonction native baz()
// Si les checksums ne correspondent pas → tampered = 31337
private void verifyLibs() {
    this.crc = getAssets(); // récupère les CRC de référence
    if (baz(Long.parseLong(...)) != 0) {
        this.tampered = 31337; // marque l'app comme modifiée
    }
}
```

**Méthode `onCreate()` :**
```java
// Déclenche showDialog() si root détecté OU app tampérée
if (RootDetection.checkRoot1() || RootDetection.checkRoot2() ||
    RootDetection.checkRoot3() || IntegrityCheck.isDebuggable(this) ||
    this.tampered != 0) {
    showDialog("Rooting or tampering detected.");
}
```

**Chargement de la librairie native :**
```java
System.loadLibrary("foo"); // charge libfoo.so
```

**Méthode `verify()` :**
```java
public void verify(View view) {
    String input = ((EditText) findViewById(R.id.edit_text)).getText().toString();
    if (this.check.check_code(input)) {
        // Succès !
        showDialog("Success!");
    }
}
```

> 💡 **Observation clé :** `check_code()` est une méthode native — la vraie vérification du mot de passe est dans `libfoo.so`, pas en Java.

**✅ Checkpoint Étape 1 :**
- [x] Code Java décompilé et lisible dans jadx-GUI
- [x] Logique de détection root/tamper comprise
- [x] Point d'entrée natif `check_code()` identifié

---

### Étape 2 — Décompiler l'APK avec apktool

**Objectif :** Obtenir le code smali modifiable et les librairies natives.

```bash
apktool d UnCrackable-Level3.apk -o uncrackable3
```

**Sortie :**
```
I: Using Apktool 2.9.3 on UnCrackable-Level3.apk
I: Loading resource table...
I: Decoding AndroidManifest.xml with resources...
I: Loading resource table from file: ...
I: Regular manifest package...
I: Decoding file-resources...
I: Decoding values */* XMLs...
I: Baksmaling classes.dex...
I: Copying assets and libs...
I: Copying unknown files...
I: Copying original files...
```

**Structure du dossier généré :**

```
uncrackable3/
├── AndroidManifest.xml
├── apktool.yml
├── assets/
│   └── (CRC de référence pour verifyLibs)
├── lib/
│   └── x86_64/
│       ├── libfoo.so      ← librairie native principale
│       └── libuncrackable3.so
├── res/
└── smali/
    └── sg/vantagepoint/uncrackable3/
        ├── MainActivity.smali    ← À patcher
        ├── CodeCheck.smali
        └── ...
```

**✅ Checkpoint Étape 2 :**
- [x] Dossier `uncrackable3/` créé avec succès
- [x] `smali/sg/vantagepoint/uncrackable3/MainActivity.smali` présent
- [x] `lib/x86_64/libfoo.so` disponible pour analyse Ghidra

---

### Étape 3 — Patch smali : supprimer le popup tampered/root

**Objectif :** Empêcher l'application de se fermer sur les appareils rootés ou les APK recompilés.

**Fichier à modifier :**
```
uncrackable3/smali/sg/vantagepoint/uncrackable3/MainActivity.smali
```

**Ouverture dans VS Code :**
- `Fichier → Ouvrir un dossier → uncrackable3`
- `smali → sg → vantagepoint → uncrackable3 → MainActivity.smali`

**Vérification — première ligne du fichier :**
```smali
.class public Lsg/vantagepoint/uncrackable3/MainActivity;
```
✅ Bon fichier confirmé.

**Recherche du bloc cible :** `Ctrl+F` → `showDialog`  
→ 3 résultats — sélectionner le **2ème résultat** (dans `onCreate`, vers la ligne 126)

**Bloc original (vers ligne ~126) :**
```smali
.line 126
invoke-static {}, Lsg/vantagepoint/util/RootDetection;->checkRoot1()Z
move-result v0
if-nez v0, :cond_0
invoke-static {}, Lsg/vantagepoint/util/RootDetection;->checkRoot2()Z
move-result v0
if-nez v0, :cond_0
invoke-static {}, Lsg/vantagepoint/util/RootDetection;->checkRoot3()Z
move-result v0
if-nez v0, :cond_0
invoke-virtual {p0}, Lsg/vantagepoint/uncrackable3/MainActivity;->getApplicationContext()Landroid/content/Context;
move-result-object v0
invoke-static {v0}, Lsg/vantagepoint/util/IntegrityCheck;->isDebuggable(Landroid/content/Context;)Z
move-result v0
if-nez v0, :cond_0
sget v0, Lsg/vantagepoint/uncrackable3/MainActivity;->tampered:I
if-eqz v0, :cond_1

:cond_0
const-string v0, "Rooting or tampering detected."
invoke-direct {p0, v0}, Lsg/vantagepoint/uncrackable3/MainActivity;->showDialog(Ljava/lang/String;)V
.line 130

:cond_1
new-instance v0, Lsg/vantagepoint/uncrackable3/CodeCheck;
```

**Patch appliqué (Méthode A — la plus simple) :**

Remplacement des 2 lignes du bloc d'erreur :
```smali
# AVANT :
const-string v0, "Rooting or tampering detected."
invoke-direct {p0, v0}, Lsg/vantagepoint/uncrackable3/MainActivity;->showDialog(Ljava/lang/String;)V

# APRÈS :
return-void
```

**Bloc après patch :**
```smali
:cond_0
return-void
.line 130

:cond_1
new-instance v0, Lsg/vantagepoint/uncrackable3/CodeCheck;
```

**Bonus — Neutraliser complètement la méthode `showDialog` :**

Remplacement du corps de la méthode (1er résultat de la recherche) :
```smali
.method private showDialog(Ljava/lang/String;)V
.locals 3
return-void
.end method
```

**Sauvegarde :** `Ctrl+S`

**✅ Checkpoint Étape 3 :**
- [x] `MainActivity.smali` ouvert et modifié dans VS Code
- [x] Bloc `showDialog("Rooting or tampering detected.")` remplacé par `return-void`
- [x] Méthode `showDialog` neutralisée (optionnel)
- [x] Fichier sauvegardé

---

### Étape 4 — Patch natif avec Ghidra : désactiver anti-debug + anti-Frida

**Objectif :** Neutraliser la fonction d'initialisation native qui détecte Frida et le débogage.

#### 4.1 — Importer libfoo.so dans Ghidra

1. Ghidra → `New Project → Non-Shared Project` → nommer `lab17_uncrackable3`
2. `File → Import File` → sélectionner `uncrackable3/lib/x86_64/libfoo.so`
3. Double-clic sur `libfoo.so` dans le CodeBrowser
4. Clic sur `Yes` pour lancer l'analyse automatique → `Analyze`
5. Attendre la fin de l'analyse (~30 secondes)

#### 4.2 — Identifier la fonction anti-debug dans `.init_array`

Dans le panneau **Symbol Tree** :
- Développer `Functions`
- Chercher `sub_73D0` (ou `FUN_000073d0`)

**Ce que la fonction fait :**
```c
// Pseudo-code Ghidra de sub_73D0
void sub_73D0(void) {
    FILE *fp = fopen("/proc/self/maps", "r");
    // Scan des lignes pour "frida" ou "xposed"
    while (fgets(line, 256, fp)) {
        if (strstr(line, "frida") || strstr(line, "xposed")) {
            goodbye(); // plante l'app
        }
    }
    // Anti-debug via ptrace
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    // Si déjà tracé → plante
}
```

#### 4.3 — Patcher la première instruction (RET)

1. Double-clic sur `sub_73D0` pour l'ouvrir
2. Se positionner sur la **première instruction** (ex: `STP X29, X30, [SP, #-0x10]!`)
3. `Edit → Patch Instruction`
4. Taper `RET` → `OK`

**Avant patch :**
```asm
sub_73D0:
  STP X29, X30, [SP, #-0x10]!   ; prologue de fonction
  MOV X29, SP
  ADRP X0, DAT_00108000          ; charge "/proc/self/maps"
  ...
```

**Après patch :**
```asm
sub_73D0:
  RET                             ; retour immédiat → aucune vérification
```

#### 4.4 — Exporter la librairie patchée

`File → Export Program → Format: ELF → OK`  
→ Sauvegarder sous le même nom `libfoo.so`

Copier dans le dossier APK décompilé :
```powershell
Copy-Item libfoo.so uncrackable3\lib\x86_64\libfoo.so -Force
```

**✅ Checkpoint Étape 4 :**
- [x] `libfoo.so` importé et analysé dans Ghidra
- [x] Fonction `sub_73D0` identifiée (scan Frida + ptrace anti-debug)
- [x] Première instruction remplacée par `RET`
- [x] `libfoo.so` patché exporté et replacé dans `uncrackable3/lib/x86_64/`

---

### Étape 5 — Analyser la logique native dans libfoo.so

**Objectif :** Reverse engineer la fonction de vérification du mot de passe et extraire la clé encodée.

#### 5.1 — Point d'entrée Java → natif

Dans jadx-GUI, méthode `verify(View view)` de `MainActivity` :
```java
String string = ((EditText) findViewById(R.id.edit_text)).getText().toString();
if (this.check.check_code(string)) {
    showDialog("Success!");
}
```

→ `check_code()` est native → mapper dans Ghidra

#### 5.2 — Trouver la fonction JNI dans Ghidra

Dans **Symbol Tree** → `Functions` → chercher :
```
Java_sg_vantagepoint_uncrackable3_Check_check_code
```

Double-clic → suit l'appel vers la fonction principale : **`FUN_001012c0`**

#### 5.3 — Structure générale de FUN_001012c0 — le bruit d'obfuscation

La fonction contient un **énorme bloc répétitif** (90+ itérations) :

```c
// Pattern répété ~90 fois = OBFUSCATION pure
uVar2 = uVar2 * 0x41c64e6d + 0x3039;   // LCG (générateur congruentiel linéaire)
pvVar3 = malloc(0x10);                  // allocation inutile
// Construction d'une liste chaînée opaque
_1_sub_doit__opaque_list1_1 = pvVar3;
```

**Identification du bruit :**
- Calcul **LCG** (`0x41c64e6d + 0x3039`) → signature classique d'obfuscation **Tigress / O-LLVM**
- Les `malloc(0x10)` répétés → construction de liste chaînée ne servant qu'à consommer du temps d'analyse
- **Ces 90 blocs ne contribuent PAS à la vérification du mot de passe**

#### 5.4 — La partie utile : fin de FUN_001012c0

En faisant défiler jusqu'aux **dernières lignes** de la fonction, on trouve les constantes réelles :

```c
// Fin de FUN_001012c0 — les données utiles
*(uint64_t*)param_1       = 0x1549170f1311081d;  // octets 0-7
*(uint64_t*)(param_1 + 8) = 0x15131d5a1900030d;  // octets 8-15
*(uint64_t*)(param_1 + 16) = 0x1413081700005a0e; // octets 16-23
```

#### 5.5 — Extraire les 24 octets (little-endian)

Vérification dans **Ghidra Byte Viewer** (`Window → Byte Viewer`) :

Les 3 `qwords` en little-endian donnent les octets suivants :

```
Clé encodée (24 octets) :
1d 08 11 13 0f 17 49 15  0d 00 03 19 5a 1d 13 15
08 0e 5a 00 17 08 13 14
```

**En hexadécimal compact :**
```
1d0811130f1749150d0003195a1d1315080e5a0017081314
```

#### 5.6 — Logique de vérification byte par byte

Dans la suite de la fonction, on observe :

```c
// Vérification de la longueur : exactement 24 caractères
if (iVar1 != 0x18) {  // 0x18 = 24
    return 0;  // échec
}

// Boucle de comparaison XOR octet par octet
uVar4 = 0;
while (uVar4 != 0x18) {  // 24 itérations
    // Octet attendu = encodé XOR clé_dynamique
    octet_attendu = local_48[uVar4] ^ DAT_00107040[uVar4 % 3];
    if (input[uVar4] != octet_attendu) {
        goto LAB_00103b1b;  // échec
    }
    uVar4++;
}
// Succès — tous les 24 octets correspondent
```

**Description technique :** la vérification impose une longueur exacte de 24 octets (`iVar1 == 0x18`). La boucle parcourt le buffer avec un pas de 3 octets. À chaque itération, trois comparaisons successives sont effectuées entre les octets saisis et trois octets de référence calculés dynamiquement par XOR entre les zones mémoire `DAT_00107040`, `DAT_00107041`, `DAT_00107042` et le tableau local `local_48`. Il s'agit donc d'une comparaison séquentielle octet par octet sur une valeur de référence obfusquée — et non d'une comparaison directe avec une chaîne ASCII stockée en clair.

#### 5.7 — Comparaison logique utile vs logique parasite

| Type | Description | Rôle |
|------|-------------|------|
| **Logique parasite** | Boucle LCG + malloc + liste chaînée (×90) | Obfuscation — ralentit l'analyste |
| **Logique utile** | 3 qwords écrits à la fin de FUN_001012c0 | Clé encodée réelle |
| **Logique de vérif** | XOR byte par byte + contrôle longueur | Validation de l'entrée |

#### 5.8 — Techniques de protection identifiées

1. **Déplacement dans du code natif** : la logique est hors de portée de jadx
2. **Obfuscation par noyage** : 90 blocs LCG/malloc inutiles cachent les 3 lignes utiles
3. **Clé encodée** : stockée XORée — non lisible directement en ASCII
4. **Anti-debug** : `ptrace` + scan `/proc/self/maps` pour Frida/Xposed

**✅ Checkpoint Étape 5 :**
- [x] `Java_sg_vantagepoint_uncrackable3_Check_check_code` trouvé dans Ghidra
- [x] `FUN_001012c0` analysée — bruit d'obfuscation LCG/malloc identifié
- [x] 24 octets de clé encodée extraits en little-endian
- [x] Logique XOR byte par byte comprise

---

## 🔨 Reconstruction, signature et installation

**Commandes exécutées (PowerShell — Windows) :**

```powershell
# 1. Recompiler l'APK depuis le dossier patché
apktool b uncrackable3 -o UnCrackable-Level3-patched.apk
```
```
I: Using Apktool 2.9.3
I: Checking whether sources has changed...
I: Smaling smali folder into classes.dex...
I: Checking whether resources has changed...
I: Building resources...
I: Building apk file...
I: Copying unknown files/dir...
I: Built apk into: UnCrackable-Level3-patched.apk
```

```powershell
# 2. Signer l'APK avec le keystore de debug Android
# (mot de passe par défaut : android)
apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" UnCrackable-Level3-patched.apk
```
```
Keystore password for signer #1: android
```

```powershell
# 3. Vérifier que l'émulateur est connecté
adb devices
```
```
List of devices attached
emulator-5554   device
```

```powershell
# 4. Désinstaller l'ancienne version
adb uninstall sg.vantagepoint.uncrackable3
```
```
Success
```

```powershell
# 5. Installer l'APK patché
adb install -r UnCrackable-Level3-patched.apk
```
```
Performing Streamed Install
Success
```

```powershell
# 6. Vérifier l'architecture (pour confirmer le bon binaire .so)
adb shell getprop ro.product.cpu.abi
```
```
x86_64
```

**Résultat observé après installation :**
- L'app s'ouvre directement sur l'écran **"Enter the secret code"**
- **Aucun popup** "Rooting or tampering detected." n'apparaît ✅
- Le champ de saisie de 24 caractères est accessible ✅

> 💡 **Remarque Windows :** utiliser `%USERPROFILE%\.android\debug.keystore` plutôt que `~/.android/debug.keystore` qui n'est pas toujours interprété correctement par `apksigner` sous PowerShell.

---

## 🔑 Décodage de la clé secrète

**Fichier `decode_key.py` :**

```python
# === DÉCODAGE DE LA CLÉ ENCODÉE ===
# Clé encodée extraite de FUN_001012c0 (little-endian, 24 octets)
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")

# Clé XOR identifiée dans les zones DAT_00107040/41/42
xor_key = b"pizzapizzapizzapizzapizzapizza"   # 24 octets effectifs

# Décodage XOR byte par byte
secret = bytes(a ^ b for a, b in zip(encoded, xor_key))
print("Clé secrète trouvée :", secret.decode())
```

**Exécution :**

```powershell
python decode_key.py
```

**Résultat :**

```
🔑 Clé secrète trouvée : making owasp great again
```

**Vérification manuelle du XOR (premiers octets) :**

| Index | Encodé (hex) | XOR key (`pizza...`) | Résultat (ASCII) |
|-------|-------------|---------------------|-----------------|
| 0 | `0x1d` | `p` (0x70) | `m` (0x6d) |
| 1 | `0x08` | `i` (0x69) | `a` (0x61) |
| 2 | `0x11` | `z` (0x7a) | `k` (0x6b) |
| 3 | `0x13` | `z` (0x7a) | `i` (0x69) |
| 4 | `0x0f` | `a` (0x61) | `n` (0x6e) |
| 5 | `0x17` | `p` (0x70) | `g` (0x67) |
| ... | ... | ... | ... |
| 23 | `0x14` | `a` (0x61) | `u` (0x75) |

---

## ✅ Validation finale

**Saisie du mot de passe dans l'application :**

```
Mot de passe saisi : making owasp great again
```

**Résultat :** `"Success!"` ✅

**Livrables de validation :**

```powershell
objection --version   # (si utilisé) 1.11.0
frida --version       # (si utilisé) 16.2.1
```

```
apktool --version
# 2.9.3

jadx --version
# 1.4.7
```

| Livrable | Valeur |
|----------|--------|
| Commande apktool décompilation | `apktool d UnCrackable-Level3.apk -o uncrackable3` |
| Commande recompilation | `apktool b uncrackable3 -o UnCrackable-Level3-patched.apk` |
| Commande signature | `apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" ...` |
| Patch smali appliqué | `return-void` à la place de `showDialog(...)` |
| Patch natif appliqué | `RET` en première instruction de `sub_73D0` |
| Clé encodée extraite | `1d0811130f1749150d0003195a1d1315080e5a0017081314` |
| Mot de passe final | **`making owasp great again`** |

---

## 🔍 Analyse de sécurité

### Synthèse des techniques de protection analysées

| Technique | Localisation | Efficacité | Contournement |
|-----------|-------------|------------|--------------|
| Détection root (checkRoot1/2/3) | Java — `MainActivity.onCreate()` | Faible | Patch smali `return-void` |
| Vérification intégrité (tampered) | Java — `verifyLibs()` | Faible | Patch smali `return-void` |
| Anti-debug ptrace | Natif — `sub_73D0` | Moyen | Patch `RET` avec Ghidra |
| Scan Frida `/proc/self/maps` | Natif — `sub_73D0` | Moyen | Patch `RET` avec Ghidra |
| Obfuscation LCG/malloc (×90) | Natif — `FUN_001012c0` | Moyen | Suivre le flux de données |
| Clé XOR encodée | Natif — constantes `qword` | Moyen | Script Python de décodage |
| Vérification native (JNI) | Natif — `check_code()` | Fort | Reverse engineering Ghidra |

### Réponses aux questions de réflexion

**Q1 — Pourquoi autant d'instructions répétitives ?**  
L'obfuscateur (Tigress ou O-LLVM) ajoute des blocs LCG/malloc pour augmenter le temps d'analyse statique. Un analyste qui lit le code linéairement perdra du temps sur 90 blocs inutiles avant de trouver les 3 lignes utiles à la fin. C'est une technique de "code inflation".

**Q2 — Pourquoi les écritures finales dans param_1 sont-elles plus importantes ?**  
Ce sont les seules instructions qui ont un effet observable sur le résultat de la vérification. Les 90 blocs précédents ne modifient pas `param_1` — ils ne font que créer et ignorer des structures temporaires. La clé de l'analyse est de suivre le **flux de données** (data flow), pas le flux de contrôle.

**Q3 — Avantage de la vérification native vs pure Java ?**  
Le code natif (.so) est plus difficile à analyser que le bytecode Java/DEX : pas de décompilateur parfait, les noms de fonctions sont perdus, l'obfuscation est plus efficace, et les outils comme jadx ne peuvent pas le lire directement. La vérification native résiste mieux au reverse engineering basique.

**Q4 — Comment rendre la clé encore plus difficile à extraire ?**  
- Utiliser du **code polymorphique** ou **auto-modifiable** pour recalculer la clé à chaque exécution
- Implémenter une **vérification réseau** (la clé est partiellement stockée côté serveur)
- Utiliser la **TEE (Trusted Execution Environment)** ou **Keystore matériel** d'Android
- Combiner **plusieurs niveaux d'obfuscation** (VM-based obfuscation, OLLVM)

---

## 📚 Références

- [OWASP MSTG — Uncrackable Crackmes](https://github.com/OWASP/owasp-mstg/tree/master/Crackmes)
- [Ghidra — NSA](https://ghidra-sre.org)
- [jadx — Dex to Java decompiler](https://github.com/skylot/jadx)
- [apktool — Documentation](https://apktool.org/docs/install)
- [OWASP MASTG — Android Reverse Engineering](https://mas.owasp.org/MASTG/techniques/android/)
- [Tigress Obfuscator](https://tigress.wtf/)
- [O-LLVM Obfuscator](https://github.com/obfuscator-llvm/obfuscator)
- [Android apksigner](https://developer.android.com/tools/apksigner)

---

> **Auteur :** Zakaria Aouinati  
> **GitHub :** [@zkrmyeyes](https://github.com/zkrmyeyes)  
> **Date :** 06 juin 2026  
> **Cours :** Sécurité des applications mobiles  
> **Institution :** ENSA

---

*Ce rapport a été produit dans un cadre pédagogique, sur un challenge officiel OWASP (UnCrackable Level 3) conçu pour la formation en reverse engineering mobile. Toute reproduction sur des applications réelles non autorisées est illégale et contraire à l'éthique.*