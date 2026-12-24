"""Detection rules.

Each rule is a function `(Event) -> Finding | None`. Rules only see one
event at a time (no cross-event state) except where the event itself
carries the parent/child relationship already (Sysmon EventID 1 includes
the parent's image/command line inline, so "Word spawned PowerShell" is a
single-event check, not a stateful correlation).

CWE/MITRE ATT&CK mapping is included per finding for the same reason the
vuln scanner tags CWE IDs: it lets a finding be checked against a named,
external standard instead of an ad hoc label.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from hids.events import Event

# Severity scale: 1 (informational) - 10 (critical). Kept coarse and
# consistent across rules so scores can be summed meaningfully.
SEVERITY_LOW = 3
SEVERITY_MEDIUM = 6
SEVERITY_HIGH = 8
SEVERITY_CRITICAL = 10


@dataclass
class Finding:
    rule_id: str
    severity: int
    technique: str  # MITRE ATT&CK technique ID, e.g. "T1059.001"
    description: str
    event: Event


# --- Process identity -------------------------------------------------------

# Sysmon's OriginalFileName comes from the binary's version resource, so it
# still says "PowerShell.EXE" after powershell.exe is copied to
# C:\Users\Public\svc.exe. pwsh.exe is a .NET app host whose version resource
# names its managed assembly, pwsh.dll.
_ORIGINAL_NAME_ALIASES = {"pwsh.dll": "pwsh.exe"}


def _original_name(event: Event) -> str:
    name = event.original_file_name
    return _ORIGINAL_NAME_ALIASES.get(name, name)


def _process_names(event: Event) -> set[str]:
    """The on-disk file name, plus the original file name when Sysmon recorded
    one. Rules check both, so renaming a binary doesn't get it past them."""
    return {event.image_name, _original_name(event)} - {""}


# --- Rule: encoded/obfuscated PowerShell -----------------------------------

def _prefixes(word: str, shortest: int) -> str:
    """Regex alternation of every prefix of `word` at least `shortest` long,
    longest first. PowerShell accepts any unambiguous abbreviation of a
    parameter name, so -enc, -enco and -encodedc all mean -EncodedCommand."""
    return "|".join(word[:n] for n in range(len(word), shortest - 1, -1))


# A switch starts at the beginning of the command line or after whitespace or a
# quote, and PowerShell accepts '/' and the Unicode dashes (en, em, horizontal
# bar) as well as '-' to start one.
_SWITCH = r"(?<![^\s\"'])[-/\u2013\u2014\u2015]"
_SWITCH_END = r"(?![\w-])"

# Between a parameter and its value: whitespace, or a colon (-WindowStyle:Hidden),
# then an optional quote around the value.
_VALUE = r"(?:\s+|:)[\"']?"

# Strong flags: hiding the command, bypassing policy, hiding the window. Any
# one of these is worth a High alert.
_STRONG_PS_PATTERN = re.compile(
    "|".join([
        # -EncodedCommand: alias -ec, and every abbreviation from -en up.
        rf"{_SWITCH}(?:ec|{_prefixes('encodedcommand', 2)}){_SWITCH_END}",
        # Bare -e is also -EncodedCommand, but it is short enough to turn up in
        # other places, so it only counts when a Base64 blob follows.
        rf"{_SWITCH}e{_VALUE}[A-Za-z0-9+/=]{{20,}}",
        # -ExecutionPolicy Bypass: alias -ep, abbreviations from -ex up.
        rf"{_SWITCH}(?:ep|{_prefixes('executionpolicy', 2)}){_VALUE}bypass\b",
        # -WindowStyle Hidden, from -w up; the value can also be the enum's
        # number, 1.
        rf"{_SWITCH}(?:{_prefixes('windowstyle', 1)}){_VALUE}(?:hidden|1)\b",
    ]),
    re.IGNORECASE,
)

# Weak flags: attackers use them, but so do ordinary scripts (skip the user's
# profile, never prompt). Alone they only raise a Low alert, so they still show
# up without ranking next to real indicators. Each from its shortest
# unambiguous prefix (-non, -nop; -no alone could also be -NoLogo or -NoExit).
_WEAK_PS_PATTERN = re.compile(
    "|".join([
        rf"{_SWITCH}(?:{_prefixes('noninteractive', 3)}){_SWITCH_END}",
        rf"{_SWITCH}(?:{_prefixes('noprofile', 3)}){_SWITCH_END}",
    ]),
    re.IGNORECASE,
)

# The Base64 argument of -EncodedCommand in any spelling, for decoding.
_ENCODED_ARG = re.compile(
    rf"{_SWITCH}(?:ec|{_prefixes('encodedcommand', 1)}){_VALUE}([A-Za-z0-9+/=]{{8,}})",
    re.IGNORECASE,
)


def _decoded_commands(command_line: str) -> list[str]:
    """The scripts hidden in -EncodedCommand arguments. PowerShell's encoding
    is Base64 of UTF-16LE text; anything that doesn't decode is skipped."""
    scripts = []
    for match in _ENCODED_ARG.finditer(command_line):
        blob = match.group(1)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
        except (binascii.Error, ValueError):
            continue
        scripts.append(raw.decode("utf-16-le", errors="ignore"))
    return scripts


def rule_encoded_powershell(event: Event) -> Finding | None:
    if event.event_id != 1:
        return None
    if not any("powershell" in name or "pwsh" in name for name in _process_names(event)):
        return None
    if _STRONG_PS_PATTERN.search(event.command_line):
        severity = SEVERITY_HIGH
        what = "obfuscation/execution-bypass flags"
    elif _WEAK_PS_PATTERN.search(event.command_line):
        severity = SEVERITY_LOW
        what = "only -NoProfile/-NonInteractive (routine on their own)"
    else:
        return None
    return Finding(
        rule_id="ENCODED_POWERSHELL",
        severity=severity,
        technique="T1059.001",
        description=f"PowerShell launched with {what}: {event.command_line!r}",
        event=event,
    )


# --- Rule: PowerShell download cradle -----------------------------------------

# A "download cradle" fetches a script and runs it straight from memory, e.g.
# IEX (New-Object Net.WebClient).DownloadString('http://...') or
# irm http://... | iex. Nothing lands on disk, so file-based checks never see it.
_PS_DOWNLOAD = re.compile(
    r"\b(?:DownloadString(?:Async)?|DownloadData|DownloadFile|Net\.WebClient|HttpClient|GetStringAsync"
    r"|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Start-BitsTransfer|curl|wget)\b",
    re.IGNORECASE,
)
# Running a string as code. Downloading on its own (iwr -OutFile) is routine;
# downloading *and* executing in one command line is the attack.
_PS_EXECUTE = re.compile(
    r"\biex\b|\bInvoke-Expression\b|\[scriptblock\]::create\b",
    re.IGNORECASE,
)


def rule_powershell_download_cradle(event: Event) -> Finding | None:
    if event.event_id != 1:
        return None
    if not any("powershell" in name or "pwsh" in name for name in _process_names(event)):
        return None
    # Check the plain command line and any -EncodedCommand payload. Backticks
    # are PowerShell's escape character and are ignored inside a name, so
    # I`E`X is IEX; strip them before matching.
    sources = [("on its command line", event.command_line)]
    sources += [("in its -EncodedCommand payload", s) for s in _decoded_commands(event.command_line)]
    for where, script in sources:
        script = script.replace("`", "")
        if _PS_DOWNLOAD.search(script) and _PS_EXECUTE.search(script):
            return Finding(
                rule_id="POWERSHELL_DOWNLOAD_CRADLE",
                severity=SEVERITY_HIGH,
                technique="T1059.001",
                description=f"PowerShell downloads and executes code {where}: {event.command_line!r}",
                event=event,
            )
    return None


# --- Rule: suspicious parent/child process chains ---------------------------

# Office and other document-handling apps that should not normally spawn a
# shell or scripting engine as a direct child.
_OFFICE_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "mspub.exe",
    "acrord32.exe", "acrobat.exe",
}
_SUSPICIOUS_CHILDREN = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
}


def rule_office_spawned_shell(event: Event) -> Finding | None:
    if event.event_id != 1:
        return None
    if event.parent_image_name in _OFFICE_PARENTS and _process_names(event) & _SUSPICIOUS_CHILDREN:
        return Finding(
            rule_id="OFFICE_SPAWNED_SHELL",
            severity=SEVERITY_CRITICAL,
            technique="T1566.001",
            description=(
                f"{event.parent_image_name} spawned {event.image_name} "
                f"(classic macro/exploit dropper chain): {event.command_line!r}"
            ),
            event=event,
        )
    return None


# Browsers spawning a shell is the same pattern, one step removed (drive-by
# download or malicious extension executing a payload).
_BROWSER_PARENTS = {"chrome.exe", "msedge.exe", "firefox.exe"}


def rule_browser_spawned_shell(event: Event) -> Finding | None:
    if event.event_id != 1:
        return None
    if event.parent_image_name in _BROWSER_PARENTS and _process_names(event) & _SUSPICIOUS_CHILDREN:
        return Finding(
            rule_id="BROWSER_SPAWNED_SHELL",
            severity=SEVERITY_HIGH,
            technique="T1189",
            description=(
                f"{event.parent_image_name} spawned {event.image_name}: "
                f"{event.command_line!r}"
            ),
            event=event,
        )
    return None


# --- Rule: new scheduled task (persistence) ---------------------------------

def rule_scheduled_task_created(event: Event) -> Finding | None:
    # Security log 4698 ("A scheduled task was created") is the direct
    # signal; schtasks.exe /create via Sysmon EventID 1 is the command-line
    # equivalent when the Security channel isn't being collected.
    if event.event_id == 4698:
        task_name = event.extra.get("TaskName", "<unknown>")
        return Finding(
            rule_id="SCHEDULED_TASK_CREATED",
            severity=SEVERITY_MEDIUM,
            technique="T1053.005",
            description=f"New scheduled task created: {task_name}",
            event=event,
        )
    if event.event_id == 1 and "schtasks.exe" in _process_names(event) and "/create" in event.command_line.lower():
        return Finding(
            rule_id="SCHEDULED_TASK_CREATED",
            severity=SEVERITY_MEDIUM,
            technique="T1053.005",
            description=f"schtasks.exe /create invoked: {event.command_line!r}",
            event=event,
        )
    return None


# --- Rule: LOLBin used to download/execute (living-off-the-land binaries) ---

_DOWNLOAD_INDICATORS = re.compile(r"http://|https://|-urlcache|bitstransfer|downloadstring|downloadfile", re.IGNORECASE)
_LOLBINS = {"certutil.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "bitsadmin.exe"}


def rule_lolbin_download(event: Event) -> Finding | None:
    if event.event_id != 1:
        return None
    if not _process_names(event) & _LOLBINS:
        return None
    if not _DOWNLOAD_INDICATORS.search(event.command_line):
        return None
    return Finding(
        rule_id="LOLBIN_DOWNLOAD",
        severity=SEVERITY_HIGH,
        technique="T1105",
        description=f"{event.image_name} used to fetch remote content: {event.command_line!r}",
        event=event,
    )


# --- Rule: process running from a temp/download directory -------------------

_SUSPICIOUS_PATHS = re.compile(
    r"\\appdata\\local\\temp\\|\\windows\\temp\\|\\downloads\\", re.IGNORECASE
)


def rule_exec_from_temp(event: Event) -> Finding | None:
    if event.event_id != 1:
        return None
    if not _SUSPICIOUS_PATHS.search(event.image):
        return None
    return Finding(
        rule_id="EXEC_FROM_TEMP",
        severity=SEVERITY_LOW,
        technique="T1204",
        description=f"Executable launched from a temp/download path: {event.image!r}",
        event=event,
    )


# --- Rule: renamed system binary (masquerading) ------------------------------

# The binaries the other rules watch for. Copying one under a new name is a
# standard way past name-based detection, and legitimate software has little
# reason to do it.
_RENAME_WATCHED = _SUSPICIOUS_CHILDREN | _LOLBINS | {"schtasks.exe"}


def rule_renamed_system_binary(event: Event) -> Finding | None:
    if event.event_id != 1:
        return None
    original = _original_name(event)
    if original not in _RENAME_WATCHED or event.image_name == original:
        return None
    return Finding(
        rule_id="RENAMED_SYSTEM_BINARY",
        severity=SEVERITY_HIGH,
        technique="T1036.003",
        description=f"{original} running under another name: {event.image!r}",
        event=event,
    )


ALL_RULES = [
    rule_encoded_powershell,
    rule_powershell_download_cradle,
    rule_office_spawned_shell,
    rule_browser_spawned_shell,
    rule_scheduled_task_created,
    rule_lolbin_download,
    rule_exec_from_temp,
    rule_renamed_system_binary,
]


def evaluate(event: Event) -> list[Finding]:
    findings = []
    for rule in ALL_RULES:
        finding = rule(event)
        if finding is not None:
            findings.append(finding)
    return findings
