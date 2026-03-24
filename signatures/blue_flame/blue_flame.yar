/*
    Phantom Detect — YARA Ruleset
    Project: blue_flame
    Generated: 2026-03-11 16:00:40
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_blue_flame_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects blue_flame command and control behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1071, T1095"
        project = "blue_flame"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ":memory:" nocase
        $ind0 = "beacon" nocase ascii
        $ind1 = "callback" nocase ascii
        $ind2 = "check_in" nocase ascii
        $ind3 = "heartbeat" nocase ascii

    condition:
        2 of them
}

rule phantom_blue_flame_credential_access
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects blue_flame credential access behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1003"
        project = "blue_flame"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "credential_harvest" nocase
        $s1 = "honeypot_trap" nocase
        $ind0 = "credential" nocase ascii
        $ind1 = "hashdump" nocase ascii
        $ind2 = "lsass" nocase ascii
        $ind3 = "mimikatz" nocase ascii

    condition:
        3 of them
}

rule phantom_blue_flame_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects blue_flame defense evasion behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1055"
        project = "blue_flame"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "CRITICAL" nocase
        $s1 = "CVE-2023-29468" nocase
        $s2 = "Object injection" nocase
        $s3 = "description" nocase
        $s4 = "severity" nocase
        $ind0 = "CreateRemoteThread" nocase ascii
        $ind1 = "VirtualAllocEx" nocase ascii
        $ind2 = "WriteProcessMemory" nocase ascii

    condition:
        4 of them
}

rule phantom_blue_flame_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects blue_flame discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "blue_flame"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "network discovery" nocase
        $desc1 = "network discovery" nocase

    condition:
        2 of them
}

rule phantom_blue_flame_exfiltration
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects blue_flame exfiltration behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1041"
        project = "blue_flame"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "data exfiltration" nocase

    condition:
        1 of them
}