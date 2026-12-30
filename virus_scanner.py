
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from typing import Optional


# --------------------------------------------------------------------------
# Modèle de données
# --------------------------------------------------------------------------

@dataclass
class Detection:
    """Une détection individualisée produite par une règle."""
    rule_id: str
    technique: str
    mitre: str
    severity: int                 # 1 (info) à 5 (critique)
    description: str
    evidence: str                 # extrait de la ligne concernée
    line_no: Optional[int]        # None si détecté dans une valeur de variable
    location: str                 # "ligne" ou "variable <nom> définie ligne N"


@dataclass
class ScanReport:
    file: str
    total_lines: int
    variables_tracked: int
    detections: list[Detection] = field(default_factory=list)
    iocs: dict = field(default_factory=dict)

    @property
    def score(self) -> int:
        """Score global : somme pondérée des sévérités, plafonnée à 100."""
        raw = sum(d.severity for d in self.detections)
        return min(100, raw * 4)

    @property
    def verdict(self) -> str:
        s = self.score
        if s >= 70:
            return "MALVEILLANT (forte confiance)"
        if s >= 40:
            return "SUSPECT (confiance moyenne)"
        if s > 0:
            return "PEU SUSPECT"
        return "PROPRE (aucune signature connue)"


# --------------------------------------------------------------------------
# Base de règles
# --------------------------------------------------------------------------
# Chaque règle = (id, technique, MITRE, sévérité, regex, description).
# Les regex sont insensibles à la casse et appliquées :
#   - au texte brut de chaque ligne ;
#   - au contenu des variables définies via `set` (indirection).

RULES: list[tuple[str, str, str, int, str, str]] = [
    (
        "R01", "Obfuscation : expansion retardée", "T1027", 3,
        r"setlocal\s+enabledelayedexpansion",
        "Active l'expansion retardée (!var!), mécanisme rarement légitime "
        "hors obfuscation, qui rend les valeurs dépendantes du runtime.",
    ),
    (
        "R02", "Exécution de commandes : indirection de variables", "T1027", 4,
        r"set\s+\"[a-z0-9_]+=(del|taskkill|powershell|reg|cmd|wmic|rundll32|certutil|bitsadmin|mshta|vssadmin|net|sc|shutdown)",
        "Une commande potentiellement dangereuse est stockée dans une variable "
        "au lieu d'être exécutée directement : technique d'indirection qui "
        "casse la lecture statique du flux d'exécution.",
    ),
    (
        "R03", "Exécution : PowerShell avec garde-fous neutralisés", "T1059.001", 5,
        r"powershell[^|&]*\s(-nop|-noprofile|-ep|-executionpolicy)\b",
        "Appel de PowerShell avec -nop (ignorance du profil) et/ou "
        "-ep bypass (contournement de la politique d'exécution).",
    ),
    (
        "R04", "Exécution dynamique en mémoire : Invoke-Expression", "T1059", 5,
        r"(invoke-expression|\biex\b)",
        "Évaluation de chaînes comme du code à l'exécution (Invoke-Expression) : "
        "charge exécutée en mémoire sans artefact disque supplémentaire.",
    ),
    (
        "R05", "Backdoor : reverse shell TCP sortant", "T1095", 5,
        r"net\.sockets\.tcpclient",
        "Création d'un client TCP sortant : motif central du reverse shell "
        "(la victime initie la connexion vers l'attaquant, ce qui traverse "
        "les pare-feux entrants).",
    ),
    (
        "R06", "Backdoor : boucle de lecture/exécution du canal C2", "T1059", 4,
        r"getstream\(\)|\.read\(\s*\$?bytes|sendback",
        "Boucle de lecture d'un flux réseau suivie d'une exécution des données "
        "reçues : schéma typique de canal de commande à distance interactif.",
    ),
    (
        "R07", "Persistance : clé de registre Run", "T1547.001", 5,
        r"(hkcu|hklm)[\\\\/]+software[\\\\/]+microsoft[\\\\/]+windows[\\\\/]+currentversion[\\\\/]+run|currentversion\\\\run",
        "Écriture dans une clé de registre Run : la commande sera réexécutée "
        "automatiquement à chaque ouverture de session (persistance).",
    ),
    (
        "R08", "Anti-forensique : auto-suppression du script", "T1070.004", 5,
        r"del\s+(\"%?~f0\"?|%~f0|\"%~dp0)",
        "Le script supprime son propre fichier pendant son exécution "
        "(suppression de l'artefact principal pour gêner l'analyse post-incident).",
    ),
    (
        "R09", "Anti-forensique : purge du dossier temporaire", "T1070.004", 4,
        r"del\s+/f\s+/q\s+%temp%",
        "Suppression forcée du contenu du dossier temporaire : élimination de "
        "traces et de fichiers intermédiaires.",
    ),
    (
        "R10", "Disruption : arrêt forcé de processus système", "T1489", 4,
        r"taskkill\s+/f\s+/im\s+(explorer|winlogon|csrss|lsass|svchost)\.exe",
        "Arrêt forcé d'un processus système critique (perturbation de "
        "l'utilisateur, masquage d'activités en cours).",
    ),
    (
        "R11", "Reconnaissance : découverte d'environnement", "T1012", 2,
        r"for\s+/f[^\n]*powershell[^\n]*env:",
        "Interrogation dynamique des variables d'environnement système via "
        "PowerShell embarqué dans une boucle for /f.",
    ),
    (
        "R12", "Obfuscation : construction de code par remplacement", "T1027", 4,
        r"-replace\s+",
        "Transformation de chaînes par remplacement juste avant exécution : "
        "le code final n'existe nulle part sur le disque.",
    ),
    (
        "R13", "Exécution : cmd /c imbriqué", "T1059.003", 2,
        r"cmd\s+/c\s+",
        "Ré-exécution imbriquée de l'interpréteur de commandes.",
    ),
    (
        "R14", "Évasion : encodage / téléchargement masqué", "T1027 / T1105", 4,
        r"(encodedcommand|-enc\b|frombase64string|downloadstring|iwr\b|invoke-webrequest|net\.webclient|http://|https://)",
        "Encodage Base64, téléchargement distant ou décodage en mémoire : "
        "techniques courantes de mise en place de charge secondaire.",
    ),
    (
        "R15", "Destruction : formatage ou suppression étendue", "T1485", 5,
        r"(format\s+[a-z]:|cipher\s+/w|vssadmin\s+delete\s+shadows|rd\s+/s\s+/q|del\s+/[sf].*\\windows)",
        "Destruction de données : formatage, suppression de clichés "
        "instantanés (anti-restauration) ou suppression récursive large.",
    ),

    # -- Signatures Shell (bash / sh) — R16 est réservé à l'heuristique
    #    des variables mortes (ajoutée dynamiquement par le moteur) ------
    (
        "R17", "Destruction : suppression forcée récursive (rm -rf)", "T1485", 4,
        r"\brm\s+(?=[^|;&\n]*-[a-z]*r)(?=[^|;&\n]*-[a-z]*f)",
        "Suppression forcée et récursive (rm -rf) : destruction "
        "irréversible, souvent utilisée pour effacer des traces ou des "
        "données ciblées.",
    ),
    (
        "R18", "Exécution : téléchargement exécuté à la volée", "T1105 / T1059", 5,
        r"\b(curl|wget)\b[^|;\n]*\|\s*(?:ba|z|k)?sh\b",
        "Un script distant est téléchargé puis pipe vers un interprète "
        "(curl | bash) : charge exécutée sans vérification ni artefact "
        "local persistant.",
    ),
    (
        "R19", "Backdoor : reverse shell Shell", "T1059.004 / T1095", 5,
        r"(/dev/tcp/|\bbash\s+-i\b|\bncat?\s+[^|;&\n]*\s-e\s+)",
        "Canal interactif type reverse shell : /dev/tcp, bash -i ou "
        "netcat avec -e (la victime initie la connexion vers "
        "l'attaquant, ce qui traverse les pare-feux entrants).",
    ),
    (
        "R20", "Évasion : décodage Base64 vers interprète", "T1140 / T1059", 5,
        r"\bbase64\s+(-d|--decode)[^|;\n]*\|\s*(?:ba|z|k)?sh\b",
        "Chaîne décodée puis exécutée directement : le code réel n'apparaît "
        "jamais en clair dans le script (obfuscation par encodage).",
    ),
    (
        "R21", "Élévation : permissions ouvertes (777 / setuid)", "T1548.001", 3,
        r"chmod\s+(?:-R\s+)?777\b|\bchmod\s+[ug]*\+s\b",
        "Permissions ouvertes à tous (777) ou bit setuid posé : favorise "
        "l'exécution avec les droits d'un autre utilisateur.",
    ),
    (
        "R22", "Persistance : planification cron", "T1053.003", 4,
        r"/etc/cron|\bcrontab\s+-[er]\b",
        "Écriture dans la planification système (cron) ou modification du "
        "crontab : ré-exécution automatique de la charge (persistance).",
    ),
    (
        "R23", "Évasion : désactivation des protections", "T1562.001", 4,
        r"iptables\s+-F|ufw\s+disable|systemctl\s+(?:stop|disable)\s+(?:ufw|firewalld|iptables|selinux)",
        "Purge du pare-feu ou arrêt des protections locales : ouverture "
        "du réseau pour les étapes suivantes de l'attaque.",
    ),
    (
        "R24", "Destruction : écriture brute sur disque", "T1485", 5,
        r"\bmkfs\.\w+|\bdd\s+[^|;\n]*of=/dev/(?:sd|nvme|hd)",
        "Formatage (mkfs) ou écriture directe sur le périphérique brut "
        "(dd of=/dev/...) : destruction totale des données.",
    ),
    (
        "R25", "Persistance : clé SSH ajoutée (authorized_keys)", "T1098.004", 4,
        r"(?:>>?|tee\s+)[^\n]*\.ssh/authorized_keys",
        "Ajout d'une clé publique dans authorized_keys : reconnexion "
        "future sans mot de passe (persistance et accès maintenu).",
    ),
]

COMPILED_RULES = [
    (rid, tech, mitre, sev, re.compile(rx, re.IGNORECASE), desc)
    for rid, tech, mitre, sev, rx, desc in RULES
]


# --------------------------------------------------------------------------
# Extraction des variables et des IOC
# --------------------------------------------------------------------------

VAR_DEF_RE = re.compile(r"^\s*set\s+\"([a-z0-9_]+)=(.*)\"\s*$", re.IGNORECASE)
IP_PORT_RE = re.compile(
    r"(?<![.\d])(\d{1,3}(?:\.\d{1,3}){3})[',\"\s,]+(\d{2,5})"
)


def extract_variables(lines: list[str]) -> dict[str, tuple[str, int]]:
    """Retourne {nom_variable: (valeur, numéro_de_ligne)}."""
    variables: dict[str, tuple[str, int]] = {}
    for idx, line in enumerate(lines, start=1):
        m = VAR_DEF_RE.match(line)
        if m:
            variables[m.group(1).lower()] = (m.group(2), idx)
    return variables


def find_dead_variables(lines: list[str], variables: dict) -> list[str]:
    """Variables définies mais jamais référencées (%nom% ou !nom!) : bruit."""
    dead = []
    for name in variables:
        used = any(
            (f"%{name}%" in l.lower()) or (f"!{name}!" in l.lower())
            for l in lines
        )
        if not used:
            dead.append(name)
    return dead


def extract_iocs(lines: list[str], variable_values: list[str]) -> dict:
    """Extrait IP:port, ports et chemins de registre (indicateurs)."""
    haystacks = lines + variable_values
    iocs: dict = {"ip_port": set(), "registry_keys": set(), "ports": set()}

    for text in haystacks:
        for ip, port in IP_PORT_RE.findall(text):
            # Filtre les adresses non routables de documentation et local-only
            if not ip.startswith(("127.", "0.")):
                iocs["ip_port"].add(f"{ip}:{port}")
                iocs["ports"].add(port)
        for m in re.findall(
            r"(?:hkcu|hklm)\\\\?software\\\\?[^\s\"]+", text, re.IGNORECASE
        ):
            iocs["registry_keys"].add(m)

    iocs = {k: sorted(v) for k, v in iocs.items()}
    return iocs


# --------------------------------------------------------------------------
# Moteur d'analyse
# --------------------------------------------------------------------------

class BatchStaticScanner:
    def __init__(self, path: str):
        self.path = path
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            self.lines = fh.read().splitlines()
        self.variables = extract_variables(self.lines)
        self.report = ScanReport(
            file=path,
            total_lines=len(self.lines),
            variables_tracked=len(self.variables),
        )

    # -- analyse d'un texte contre toutes les règles ------------------
    def _scan_text(self, text: str, line_no: Optional[int], location: str):
        for rid, tech, mitre, sev, rx, desc in COMPILED_RULES:
            m = rx.search(text)
            if not m:
                continue
            # R02 ne doit détecter QUE les définitions de variables
            if rid == "R02" and line_no is None:
                continue
            evidence = text.strip()
            if len(evidence) > 120:
                # centre l'extrait sur la correspondance
                s = max(0, m.start() - 60)
                evidence = "..." + text[s:s + 120].strip() + "..."
            # évite les doublons stricts (même règle, même preuve)
            if any(
                d.rule_id == rid and d.evidence == evidence
                for d in self.report.detections
            ):
                continue
            self.report.detections.append(
                Detection(
                    rule_id=rid,
                    technique=tech,
                    mitre=mitre,
                    severity=sev,
                    description=desc,
                    evidence=evidence,
                    line_no=line_no,
                    location=location,
                )
            )

    # -- analyse complète ---------------------------------------------
    def scan(self) -> ScanReport:
        # 1) Lignes brutes
        for idx, line in enumerate(self.lines, start=1):
            self._scan_text(line, idx, f"ligne {idx}")

        # 2) Contenu des variables (indirection de Phase 2)
        for name, (value, def_line) in self.variables.items():
            self._scan_text(
                value, None, f"variable '{name}' définie ligne {def_line}"
            )

        # 3) Variables mortes = bruit volontaire
        dead = find_dead_variables(self.lines, self.variables)
        if len(dead) >= 5:
            self.report.detections.append(
                Detection(
                    rule_id="R16",
                    technique="Obfuscation : bruit et leurrage",
                    mitre="T1027",
                    severity=2,
                    description=(
                        f"{len(dead)} variables définies mais jamais utilisées "
                        f"({', '.join(dead[:8])}{'...' if len(dead) > 8 else ''}) : "
                        "bruit destiné à perturber l'analyse statique."
                    ),
                    evidence=f"Variables mortes : {', '.join(dead[:8])}",
                    line_no=None,
                    location="ensemble du script",
                )
            )

        # 4) IOC
        values = [v for v, _ in self.variables.values()]
        self.report.iocs = extract_iocs(self.lines, values)

        # Tri : sévérité décroissante
        self.report.detections.sort(key=lambda d: -d.severity)
        return self.report


# --------------------------------------------------------------------------
# Rendu du rapport
# --------------------------------------------------------------------------

SEV_LABEL = {5: "CRITIQUE", 4: "ÉLEVÉ  ", 3: "MOYEN  ", 2: "FAIBLE  ", 1: "INFO   "}


def render_text(report: ScanReport, verbose: bool) -> str:
    out: list[str] = []
    bar = "=" * 78
    out.append(bar)
    out.append(f"RAPPORT D'ANALYSE STATIQUE : {report.file}")
    out.append(f"Lignes analysées : {report.total_lines} | "
               f"Variables suivies : {report.variables_tracked}")
    out.append(bar)
    out.append(f"SCORE    : {report.score}/100")
    out.append(f"VERDICT  : {report.verdict}")
    out.append(f"DÉTECTIONS: {len(report.detections)}")
    out.append("")

    for d in report.detections:
        out.append(f"[{d.rule_id}] [{SEV_LABEL.get(d.severity, '?')}] "
                   f"{d.technique}  (MITRE {d.mitre})")
        out.append(f"    Emplacement : {d.location}")
        if verbose:
            out.append(f"    Description : {d.description}")
        out.append(f"    Preuve      : {d.evidence}")
        out.append("")

    if report.iocs.get("ip_port") or report.iocs.get("registry_keys"):
        out.append("-" * 78)
        out.append("INDICATEURS DE COMPROMISSION (IOC)")
        for item in report.iocs.get("ip_port", []):
            out.append(f"    C2 potentiel (IP:port)   : {item}")
        for item in report.iocs.get("registry_keys", []):
            out.append(f"    Clé de registre          : {item}")
        if report.iocs.get("ports"):
            out.append(f"    Ports observés           : "
                       f"{', '.join(report.iocs['ports'])}")
        out.append("")

    out.append(bar)
    out.append("Note : analyse statique uniquement. Un verdict négatif n'exclut "
               "pas un comportement malveillant au runtime (exécution en "
               "sandbox recommandée).")
    out.append(bar)
    return "\n".join(out)


def render_json(report: ScanReport) -> str:
    data = asdict(report)
    data["score"] = report.score
    data["verdict"] = report.verdict
    return json.dumps(data, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# Point d'entrée
# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scanner statique de scripts Batch (.bat/.cmd) et Shell "
                    "(.sh/.bash) suspects. Usage défensif : détection de "
                    "techniques, IOC, mapping MITRE."
    )
    parser.add_argument("fichier", help="script .bat ou .cmd à analyser")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="affiche la description complète de chaque règle")
    parser.add_argument("--json", metavar="FICHIER",
                        help="exporte aussi le rapport en JSON")
    args = parser.parse_args()

    try:
        scanner = BatchStaticScanner(args.fichier)
    except OSError as exc:
        print(f"Erreur de lecture : {exc}", file=sys.stderr)
        return 2

    report = scanner.scan()
    print(render_text(report, args.verbose))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(render_json(report))
        print(f"\nRapport JSON exporté : {args.json}")

    # Code retour : 0 = propre, 1 = détections présentes
    return 0 if not report.detections else 1


if __name__ == "__main__":
    sys.exit(main())