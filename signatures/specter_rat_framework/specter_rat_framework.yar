/*
    Phantom Detect — YARA Ruleset
    Project: specter_rat_framework
    Generated: 2026-03-11 16:00:40
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_specter_rat_framework_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter_rat_framework command and control behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1071, T1095"
        project = "specter_rat_framework"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "heartbeat_interval" nocase
        $s1 = "is_active" nocase
        $ind0 = "beacon" nocase ascii
        $ind1 = "callback" nocase ascii
        $ind2 = "check_in" nocase ascii
        $ind3 = "heartbeat" nocase ascii

    condition:
        3 of them
}

rule phantom_specter_rat_framework_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter_rat_framework defense evasion behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1027, T1027.002, T1027.013, T1055, T1497"
        project = "specter_rat_framework"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "utf-8" nocase
        $ind0 = "CreateRemoteThread" nocase ascii
        $ind1 = "VirtualAllocEx" nocase ascii
        $ind2 = "WriteProcessMemory" nocase ascii
        $ind3 = "sandbox" nocase ascii
        $ind4 = "virtualbox" nocase ascii
        $ind5 = "vm_detect" nocase ascii
        $ind6 = "vmware" nocase ascii

    condition:
        4 of them
}

rule phantom_specter_rat_framework_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter_rat_framework discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "specter_rat_framework"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "network discovery" nocase
        $desc1 = "network discovery" nocase
        $desc2 = "network discovery" nocase
        $desc3 = "network discovery" nocase
        $desc4 = "network discovery" nocase
        $desc5 = "network discovery" nocase

    condition:
        3 of them
}

rule phantom_specter_rat_framework_execution
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter_rat_framework execution behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1059.006"
        project = "specter_rat_framework"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "<module>" nocase
        $s1 = "exec" nocase

    condition:
        2 of them
}

rule phantom_specter_rat_framework_exfiltration
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter_rat_framework exfiltration behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1041"
        project = "specter_rat_framework"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "data exfiltration" nocase
        $desc1 = "data exfiltration" nocase

    condition:
        2 of them
}

rule phantom_specter_rat_framework_lateral_movement
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter_rat_framework lateral movement behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1021"
        project = "specter_rat_framework"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "lateral movement" nocase
        $desc1 = "lateral movement" nocase
        $desc2 = "lateral movement" nocase
        $desc3 = "lateral movement" nocase

    condition:
        2 of them
}

rule phantom_specter_rat_framework_persistence
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter_rat_framework persistence behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1547"
        project = "specter_rat_framework"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "startup persistence" nocase

    condition:
        1 of them
}