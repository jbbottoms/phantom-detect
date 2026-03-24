/*
    Phantom Detect — YARA Ruleset
    Project: emerald-rain
    Generated: 2026-03-11 16:17:45
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_emerald_rain_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects emerald-rain command and control behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1071, T1095"
        project = "emerald-rain"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $ind0 = "beacon" nocase ascii
        $ind1 = "callback" nocase ascii
        $ind2 = "check_in" nocase ascii
        $ind3 = "heartbeat" nocase ascii

    condition:
        2 of them
}

rule phantom_emerald_rain_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects emerald-rain defense evasion behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1027, T1027.002"
        project = "emerald-rain"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "ascii" nocase

    condition:
        1 of them
}

rule phantom_emerald_rain_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects emerald-rain discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "emerald-rain"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "network discovery" nocase
        $desc1 = "network discovery" nocase
        $desc2 = "network discovery" nocase
        $desc3 = "network discovery" nocase

    condition:
        2 of them
}

rule phantom_emerald_rain_lateral_movement
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects emerald-rain lateral movement behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1570"
        project = "emerald-rain"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "Unique identity for each infected node." nocase

    condition:
        1 of them
}