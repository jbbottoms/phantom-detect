/*
    Phantom Detect — YARA Ruleset
    Project: nightwatch
    Generated: 2026-03-11 16:00:40
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_nightwatch_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects nightwatch command and control behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1095"
        project = "nightwatch"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "raw socket" nocase

    condition:
        1 of them
}

rule phantom_nightwatch_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects nightwatch defense evasion behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1027.013"
        project = "nightwatch"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "encryption usage" nocase

    condition:
        1 of them
}

rule phantom_nightwatch_execution
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects nightwatch execution behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1059.006"
        project = "nightwatch"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "dynamic code execution" nocase
        $desc1 = "dynamic code execution" nocase
        $desc2 = "dynamic code execution" nocase

    condition:
        3 of them
}

rule phantom_nightwatch_persistence
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects nightwatch persistence behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1547"
        project = "nightwatch"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "startup persistence" nocase
        $desc1 = "startup persistence" nocase

    condition:
        2 of them
}