"""
Phantom Detect — YARA Rule Generator
Generates YARA detection rules from behavioral indicators.
"""

import re
import os
from datetime import datetime
from analyzers.code_analyzer import Indicator, ThreatCategory


class YaraGenerator:
    """Generates YARA rules from extracted behavioral indicators."""

    def __init__(self, author: str = "Phantom Detect (Jaret Bottoms + Orion)"):
        self.author = author

    def _sanitize_name(self, name: str) -> str:
        """Make a valid YARA rule name."""
        return re.sub(r'[^a-zA-Z0-9_]', '_', name)

    def _escape_yara_string(self, s: str) -> str:
        """Escape a string for YARA."""
        return s.replace('\\', '\\\\').replace('"', '\\"')

    def generate_rule(self, indicators: list[Indicator], project_name: str,
                      rule_name: str = "", description: str = "") -> str:
        """Generate a single YARA rule from a group of indicators."""
        if not indicators:
            return ""

        if not rule_name:
            rule_name = f"phantom_{self._sanitize_name(project_name)}"

        if not description:
            cats = set(ind.category.value for ind in indicators)
            description = f"Detects {project_name} — behaviors: {', '.join(sorted(cats))}"

        # Collect unique strings
        all_strings = set()
        all_patterns = set()
        mitre_ids = set()

        for ind in indicators:
            for s in ind.strings:
                if len(s) >= 4 and not s.isspace():
                    all_strings.add(s)
            for p in ind.patterns:
                all_patterns.add(p)
            if ind.mitre_id:
                mitre_ids.add(ind.mitre_id)

        # Build strings section
        string_defs = []
        string_names = []

        for i, s in enumerate(sorted(all_strings)[:30]):  # Cap at 30 strings
            name = f"$s{i}"
            string_names.append(name)
            string_defs.append(f'        {name} = "{self._escape_yara_string(s)}" nocase')

        # Add regex patterns for key behavioral indicators
        for i, ind in enumerate(indicators[:15]):  # Cap at 15 patterns
            if ind.api_calls:
                for api in ind.api_calls:
                    name = f"$api{i}"
                    string_names.append(name)
                    string_defs.append(f'        {name} = "{self._escape_yara_string(api)}" nocase ascii wide')

        # Add key detection strings based on indicator names
        indicator_strings = set()
        for ind in indicators:
            if ind.name == "reverse_shell":
                indicator_strings.update(["reverse", "shell", "/dev/tcp", "bash -i"])
            elif ind.name == "keylogger":
                indicator_strings.update(["keylog", "GetAsyncKeyState", "SetWindowsHookEx"])
            elif ind.name == "process_injection":
                indicator_strings.update(["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])
            elif ind.name == "credential_harvesting":
                indicator_strings.update(["mimikatz", "lsass", "credential", "hashdump"])
            elif ind.name == "dns_tunneling":
                indicator_strings.update(["dns_tunnel", "TXT record", "dns_exfil"])
            elif ind.name == "c2_beacon":
                indicator_strings.update(["beacon", "heartbeat", "callback", "check_in"])
            elif ind.name == "anti_debug":
                indicator_strings.update(["IsDebuggerPresent", "ptrace", "anti_debug"])
            elif ind.name == "sandbox_detection":
                indicator_strings.update(["sandbox", "vmware", "virtualbox", "vm_detect"])
            elif ind.name == "rootkit_indicators":
                indicator_strings.update(["sys_call_table", "rootkit", "kallsyms"])

        for i, s in enumerate(sorted(indicator_strings)):
            name = f"$ind{i}"
            if name not in string_names:
                string_names.append(name)
                string_defs.append(f'        {name} = "{self._escape_yara_string(s)}" nocase ascii')

        if not string_defs:
            # Fallback — use indicator descriptions as detection strings
            for i, ind in enumerate(indicators[:10]):
                name = f"$desc{i}"
                keyword = ind.name.replace("_", " ")
                string_names.append(name)
                string_defs.append(f'        {name} = "{self._escape_yara_string(keyword)}" nocase')

        # Determine severity
        max_severity = "low"
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        for ind in indicators:
            if severity_order.get(ind.severity, 0) > severity_order.get(max_severity, 0):
                max_severity = ind.severity

        # Determine condition threshold
        total_strings = len(string_names)
        if total_strings <= 3:
            threshold = total_strings
        elif total_strings <= 8:
            threshold = max(2, total_strings // 2)
        else:
            threshold = max(3, total_strings // 3)

        # Build rule
        strings_block = '\n'.join(string_defs)
        mitre_str = ', '.join(sorted(mitre_ids))

        rule = f"""rule {rule_name}
{{
    meta:
        author = "{self.author}"
        description = "{self._escape_yara_string(description)}"
        date = "{datetime.now().strftime('%Y-%m-%d')}"
        severity = "{max_severity}"
        mitre_attack = "{mitre_str}"
        project = "{project_name}"
        generated_by = "Phantom Detect v1.0.0"

    strings:
{strings_block}

    condition:
        {threshold} of them
}}"""
        return rule

    def generate_per_category(self, indicators: list[Indicator],
                               project_name: str) -> list[str]:
        """Generate one YARA rule per threat category."""
        rules = []
        by_category = {}

        for ind in indicators:
            cat = ind.category.value
            if cat not in by_category:
                by_category[cat] = []
            by_category[cat].append(ind)

        for cat, cat_indicators in sorted(by_category.items()):
            rule_name = f"phantom_{self._sanitize_name(project_name)}_{cat}"
            description = f"Detects {project_name} {cat.replace('_', ' ')} behavior"
            rule = self.generate_rule(cat_indicators, project_name, rule_name, description)
            if rule:
                rules.append(rule)

        return rules

    def generate_ruleset(self, indicators: list[Indicator], project_name: str,
                          mode: str = "combined") -> str:
        """
        Generate a complete YARA ruleset.
        
        mode: "combined" = one rule for all indicators
              "per_category" = one rule per MITRE category  
        """
        header = f"""/*
    Phantom Detect — YARA Ruleset
    Project: {project_name}
    Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    Author: {self.author}
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

"""
        if mode == "combined":
            rule = self.generate_rule(indicators, project_name)
            return header + rule
        else:
            rules = self.generate_per_category(indicators, project_name)
            return header + '\n\n'.join(rules)

    def save_ruleset(self, content: str, output_path: str):
        """Save a YARA ruleset to file."""
        os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
        with open(output_path, 'w') as f:
            f.write(content)
        return output_path
