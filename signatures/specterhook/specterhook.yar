/*
    Phantom Detect — YARA Ruleset
    Project: specterhook
    Generated: 2026-03-11 16:00:40
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_specterhook_collection
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specterhook collection behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1113"
        project = "specterhook"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "screen capture" nocase

    condition:
        1 of them
}

rule phantom_specterhook_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specterhook command and control behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1071, T1095"
        project = "specterhook"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "${BLUE}[1/5]${NC} Checking Python version..." nocase
        $ind0 = "beacon" nocase ascii
        $ind1 = "callback" nocase ascii
        $ind2 = "check_in" nocase ascii
        $ind3 = "heartbeat" nocase ascii

    condition:
        2 of them
}

rule phantom_specterhook_credential_access
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specterhook credential access behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1003"
        project = "specterhook"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "attack_type" nocase
        $s1 = "credential_harvesting" nocase
        $ind0 = "credential" nocase ascii
        $ind1 = "hashdump" nocase ascii
        $ind2 = "lsass" nocase ascii
        $ind3 = "mimikatz" nocase ascii

    condition:
        3 of them
}

rule phantom_specterhook_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specterhook discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "specterhook"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "network discovery" nocase

    condition:
        1 of them
}

rule phantom_specterhook_exfiltration
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specterhook exfiltration behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1041"
        project = "specterhook"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "data exfiltration" nocase

    condition:
        1 of them
}

rule phantom_specterhook_persistence
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specterhook persistence behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1547"
        project = "specterhook"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "startup persistence" nocase

    condition:
        1 of them
}