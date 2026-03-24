"""
Phantom Detect — Code Analyzer
Parses source code to extract behavioral indicators for detection signature generation.
"""

import re
import os
import ast
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ThreatCategory(Enum):
    """MITRE ATT&CK-aligned threat categories."""
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"
    EXECUTION = "execution"
    IMPACT = "impact"


@dataclass
class Indicator:
    """A single behavioral indicator extracted from source code."""
    name: str
    category: ThreatCategory
    description: str
    severity: str  # low, medium, high, critical
    mitre_id: str = ""
    source_file: str = ""
    source_line: int = 0
    source_context: str = ""
    # Signature-relevant fields
    strings: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)
    api_calls: list[str] = field(default_factory=list)
    network_iocs: list[str] = field(default_factory=list)
    file_paths: list[str] = field(default_factory=list)
    registry_keys: list[str] = field(default_factory=list)


# --- Behavioral Pattern Signatures ---
# format: (pattern_regex, indicator_name, category, severity, mitre_id, description)

PYTHON_PATTERNS = [
    # Execution
    (r"subprocess\.(?:Popen|call|run|check_output)\s*\(", "subprocess_execution",
     ThreatCategory.EXECUTION, "medium", "T1059.006",
     "Subprocess execution — command/script interpreter invocation"),
    (r"os\.system\s*\(", "os_system_call",
     ThreatCategory.EXECUTION, "medium", "T1059.006",
     "os.system() — direct shell command execution"),
    (r"exec\s*\(|eval\s*\(", "dynamic_code_execution",
     ThreatCategory.EXECUTION, "high", "T1059.006",
     "Dynamic code execution via exec()/eval()"),
    (r"ctypes\.(?:CDLL|WinDLL|windll|cdll)", "native_api_access",
     ThreatCategory.EXECUTION, "high", "T1106",
     "Native API access via ctypes — FFI bridge to system libraries"),

    # Persistence
    (r"(?:winreg|_winreg)\.(?:SetValue|CreateKey|SetValueEx)", "registry_modification",
     ThreatCategory.PERSISTENCE, "high", "T1547.001",
     "Windows registry modification for persistence"),
    (r"(?:schtasks|at\s+\d|crontab)", "scheduled_task",
     ThreatCategory.PERSISTENCE, "high", "T1053",
     "Scheduled task/cron creation for persistence"),
    (r"(?:startup|autorun|init\.d|systemd|rc\.local)", "startup_persistence",
     ThreatCategory.PERSISTENCE, "high", "T1547",
     "Boot/logon autostart execution"),

    # Defense Evasion
    (r"base64\.(?:b64encode|b64decode|encodebytes)", "base64_encoding",
     ThreatCategory.DEFENSE_EVASION, "medium", "T1027",
     "Base64 encoding/decoding — potential obfuscation"),
    (r"(?:xor|XOR)\s*\(|(?:chr\(ord\(.*?\)\s*\^)", "xor_encoding",
     ThreatCategory.DEFENSE_EVASION, "high", "T1027",
     "XOR encoding — common malware obfuscation technique"),
    (r"(?:AES|DES|Blowfish|ChaCha|Fernet)\s*[\(.]", "encryption_usage",
     ThreatCategory.DEFENSE_EVASION, "medium", "T1027.013",
     "Encryption library usage — potential data obfuscation"),
    (r"anti_?debug|is_?debugger|ptrace|IsDebuggerPresent", "anti_debug",
     ThreatCategory.DEFENSE_EVASION, "critical", "T1622",
     "Anti-debugging detection — debugger/sandbox evasion"),
    (r"(?:sandbox|vm_?detect|virtual_?machine|vmware|virtualbox|qemu)", "sandbox_detection",
     ThreatCategory.DEFENSE_EVASION, "critical", "T1497",
     "Virtualization/sandbox detection — analysis evasion"),
    (r"(?:polymorphi|metamorphi|mutate|morph|obfuscat)", "code_mutation",
     ThreatCategory.DEFENSE_EVASION, "critical", "T1027.002",
     "Code mutation/obfuscation — polymorphic/metamorphic behavior"),

    # Credential Access
    (r"(?:mimikatz|lsass|sam\s+dump|hashdump|credential|passwd|shadow)", "credential_harvesting",
     ThreatCategory.CREDENTIAL_ACCESS, "critical", "T1003",
     "Credential dumping indicators"),
    (r"(?:keylog|key_?hook|GetAsyncKeyState|SetWindowsHookEx)", "keylogger",
     ThreatCategory.CREDENTIAL_ACCESS, "critical", "T1056.001",
     "Keystroke logging/input capture"),
    (r"(?:chrome|firefox|edge).*(?:login|password|cookie|credential)", "browser_credentials",
     ThreatCategory.CREDENTIAL_ACCESS, "critical", "T1555.003",
     "Browser credential/cookie extraction"),

    # C2
    (r"(?:socket\.socket|connect\(|bind\(|listen\()", "raw_socket",
     ThreatCategory.COMMAND_AND_CONTROL, "medium", "T1095",
     "Raw socket operations — potential C2 communication"),
    (r"(?:reverse.?shell|reverse.?connect|bind.?shell)", "reverse_shell",
     ThreatCategory.COMMAND_AND_CONTROL, "critical", "T1059",
     "Reverse/bind shell implementation"),
    (r"(?:beacon|heartbeat|check.?in|phone.?home|callback)", "c2_beacon",
     ThreatCategory.COMMAND_AND_CONTROL, "high", "T1071",
     "C2 beaconing/callback behavior"),
    (r"(?:dns.?tunnel|dns.?exfil|dns.?covert|TXT\s+record)", "dns_tunneling",
     ThreatCategory.COMMAND_AND_CONTROL, "high", "T1071.004",
     "DNS tunneling for covert communication"),

    # Exfiltration
    (r"(?:exfil|upload|send_file|post.*data|requests\.post)", "data_exfiltration",
     ThreatCategory.EXFILTRATION, "high", "T1041",
     "Data exfiltration over C2 channel"),
    (r"(?:screenshot|screen.?capture|ImageGrab|pyautogui\.screenshot)", "screen_capture",
     ThreatCategory.COLLECTION, "high", "T1113",
     "Screen capture/screenshot functionality"),

    # Lateral Movement
    (r"(?:pass.?the.?hash|pth|wmi|psexec|smbclient|winrm)", "lateral_movement",
     ThreatCategory.LATERAL_MOVEMENT, "critical", "T1021",
     "Lateral movement technique indicators"),
    (r"(?:propagat|spread|worm|replicate|infect)", "self_propagation",
     ThreatCategory.LATERAL_MOVEMENT, "critical", "T1570",
     "Self-propagation/worm behavior"),

    # Discovery
    (r"(?:enumerate|scan|discover|recon|nmap|port.?scan)", "network_discovery",
     ThreatCategory.DISCOVERY, "medium", "T1046",
     "Network service discovery/scanning"),

    # Process Injection
    (r"(?:inject|CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|NtCreateThreadEx)",
     "process_injection",
     ThreatCategory.DEFENSE_EVASION, "critical", "T1055",
     "Process injection indicators"),
]

C_PATTERNS = [
    (r"(?:CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|NtCreateThreadEx)",
     "process_injection",
     ThreatCategory.DEFENSE_EVASION, "critical", "T1055",
     "Win32 process injection API calls"),
    (r"(?:LoadLibrary|GetProcAddress|LdrLoadDll)",
     "dynamic_loading",
     ThreatCategory.EXECUTION, "high", "T1129",
     "Dynamic library loading — potential DLL injection"),
    (r"(?:ptrace|__NR_ptrace|PTRACE_ATTACH)",
     "ptrace_usage",
     ThreatCategory.DEFENSE_EVASION, "high", "T1055.008",
     "ptrace usage — process tracing/injection on Linux"),
    (r"(?:rootkit|sys_call_table|__NR_|kallsyms)",
     "rootkit_indicators",
     ThreatCategory.DEFENSE_EVASION, "critical", "T1014",
     "Linux rootkit indicators — kernel symbol/syscall table manipulation"),
    (r"(?:socket|connect|bind|listen|accept|sendto|recvfrom)",
     "network_socket",
     ThreatCategory.COMMAND_AND_CONTROL, "medium", "T1095",
     "Network socket operations"),
    (r"(?:fork|exec[lv]p?e?|system|popen)",
     "process_creation",
     ThreatCategory.EXECUTION, "medium", "T1059",
     "Process creation/execution"),
]


class CodeAnalyzer:
    """
    Analyzes source code files for behavioral indicators that can be
    used to generate detection signatures.
    """

    def __init__(self, verbose: bool = True):
        self.verbose = verbose
        self.indicators: list[Indicator] = []
        self._compiled_python = [(re.compile(p, re.IGNORECASE), *rest) for p, *rest in PYTHON_PATTERNS]
        self._compiled_c = [(re.compile(p, re.IGNORECASE), *rest) for p, *rest in C_PATTERNS]

    def analyze_file(self, filepath: str) -> list[Indicator]:
        """Analyze a single source file for behavioral indicators."""
        ext = os.path.splitext(filepath)[1].lower()

        try:
            with open(filepath, 'r', errors='replace') as f:
                content = f.read()
                lines = content.split('\n')
        except Exception as e:
            if self.verbose:
                print(f"  [!] Could not read {filepath}: {e}")
            return []

        found = []

        if ext == '.py':
            patterns = self._compiled_python
        elif ext in ('.c', '.h', '.cpp'):
            patterns = self._compiled_c
        elif ext in ('.ps1', '.sh', '.bat'):
            patterns = self._compiled_python  # reuse Python patterns for scripts
        else:
            return []

        for compiled_re, name, category, severity, mitre_id, description in patterns:
            for i, line in enumerate(lines, 1):
                if compiled_re.search(line):
                    # Get context (3 lines around the match)
                    ctx_start = max(0, i - 2)
                    ctx_end = min(len(lines), i + 2)
                    context = '\n'.join(lines[ctx_start:ctx_end])

                    # Extract literal strings from the match
                    strings_found = re.findall(r'["\']([^"\']{4,})["\']', line)

                    indicator = Indicator(
                        name=name,
                        category=category,
                        description=description,
                        severity=severity,
                        mitre_id=mitre_id,
                        source_file=filepath,
                        source_line=i,
                        source_context=context,
                        strings=strings_found,
                        patterns=[compiled_re.pattern],
                    )
                    found.append(indicator)

        # Deduplicate by (name, source_file) — keep first occurrence only
        seen = set()
        unique = []
        for ind in found:
            key = (ind.name, ind.source_file)
            if key not in seen:
                seen.add(key)
                unique.append(ind)

        self.indicators.extend(unique)
        return unique

    def analyze_directory(self, dirpath: str, recursive: bool = True) -> list[Indicator]:
        """Analyze all source files in a directory."""
        all_indicators = []
        code_exts = {'.py', '.c', '.h', '.cpp', '.cs', '.go', '.ps1', '.sh', '.bat'}

        for root, dirs, files in os.walk(dirpath):
            dirs[:] = [d for d in dirs if not d.startswith('.') and d != '__pycache__']
            for fname in sorted(files):
                if os.path.splitext(fname)[1].lower() in code_exts:
                    filepath = os.path.join(root, fname)
                    indicators = self.analyze_file(filepath)
                    if indicators and self.verbose:
                        print(f"  [{len(indicators):2d} indicators] {filepath}")
                    all_indicators.extend(indicators)

            if not recursive:
                break

        return all_indicators

    def analyze_project(self, project_path: str) -> dict:
        """
        Analyze an entire project and return a structured report.
        """
        if self.verbose:
            print(f"\n[*] Analyzing: {project_path}")

        indicators = self.analyze_directory(project_path)

        # Group by category
        by_category = {}
        for ind in indicators:
            cat = ind.category.value
            if cat not in by_category:
                by_category[cat] = []
            by_category[cat].append(ind)

        # Group by severity
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for ind in indicators:
            by_severity[ind.severity] += 1

        # Unique MITRE techniques
        mitre_techniques = list(set(ind.mitre_id for ind in indicators if ind.mitre_id))
        mitre_techniques.sort()

        return {
            "project": os.path.basename(project_path),
            "path": project_path,
            "total_indicators": len(indicators),
            "indicators": indicators,
            "by_category": by_category,
            "by_severity": by_severity,
            "mitre_techniques": mitre_techniques,
        }
