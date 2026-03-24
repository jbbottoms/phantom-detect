/*
    Phantom Detect — YARA Ruleset
    Project: specter-eye
    Generated: 2026-03-11 16:00:40
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_specter_eye_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter-eye command and control behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1071, T1095"
        project = "specter-eye"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "check_interval_hours" nocase
        $s1 = "data/intel.db" nocase
        $ind0 = "beacon" nocase ascii
        $ind1 = "callback" nocase ascii
        $ind2 = "check_in" nocase ascii
        $ind3 = "heartbeat" nocase ascii

    condition:
        3 of them
}

rule phantom_specter_eye_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter-eye discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "specter-eye"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "network discovery" nocase
        $desc1 = "network discovery" nocase

    condition:
        2 of them
}

rule phantom_specter_eye_lateral_movement
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects specter-eye lateral movement behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1570"
        project = "specter-eye"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "PoC available" nocase
        $s1 = "Widespread XSS Vulnerability in Popular CDN Provider" nocase
        $s2 = "exploit available" nocase
        $s3 = "wildfire" nocase
        $s4 = "wormable" nocase

    condition:
        2 of them
}