/*
    Phantom Detect — YARA Ruleset
    Project: eclipse-rk
    Generated: 2026-03-11 16:00:39
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_eclipse_rk_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects eclipse-rk command and control behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1071, T1095"
        project = "eclipse-rk"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "[i] Checking prerequisites..." nocase
        $ind0 = "beacon" nocase ascii
        $ind1 = "callback" nocase ascii
        $ind2 = "check_in" nocase ascii
        $ind3 = "heartbeat" nocase ascii

    condition:
        2 of them
}

rule phantom_eclipse_rk_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects eclipse-rk defense evasion behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1014, T1055"
        project = "eclipse-rk"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $ind0 = "CreateRemoteThread" nocase ascii
        $ind1 = "VirtualAllocEx" nocase ascii
        $ind2 = "WriteProcessMemory" nocase ascii
        $ind3 = "kallsyms" nocase ascii
        $ind4 = "rootkit" nocase ascii
        $ind5 = "sys_call_table" nocase ascii

    condition:
        3 of them
}

rule phantom_eclipse_rk_execution
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects eclipse-rk execution behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1059, T1059.006, T1129"
        project = "eclipse-rk"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "SYSTEM\\\\CurrentControlSet\\\\Services\\\\EclipseRootkit" nocase

    condition:
        1 of them
}