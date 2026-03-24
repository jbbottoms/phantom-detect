/*
    Phantom Detect — YARA Ruleset
    Project: venomstrike
    Generated: 2026-03-11 16:00:36
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_venomstrike_collection
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects venomstrike collection behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1113"
        project = "venomstrike"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "screen capture" nocase

    condition:
        1 of them
}

rule phantom_venomstrike_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects venomstrike command and control behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1071, T1095"
        project = "venomstrike"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "      Beacon: {result.get(" nocase
        $s1 = ", 1)[0]}/.well-known/trap_{datetime.now().strftime(" nocase
        $s2 = "activation_beacon" nocase
        $s3 = "beacon_interval_seconds" nocase
        $s4 = "callback_endpoint" nocase
        $s5 = "{original_phish_url.rsplit(" nocase
        $s6 = "{self.c2_server}/file_events" nocase
        $ind0 = "beacon" nocase ascii
        $ind1 = "callback" nocase ascii
        $ind2 = "check_in" nocase ascii
        $ind3 = "heartbeat" nocase ascii

    condition:
        3 of them
}

rule phantom_venomstrike_credential_access
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects venomstrike credential access behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1003, T1056.001, T1555.003"
        project = "venomstrike"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ".config/google-chrome/Default/Login Data" nocase
        $s1 = "192.168.1.1" nocase
        $s2 = "Generate realistic fake credentials by type." nocase
        $s3 = "Phase 2: Analyze exfiltrated credentials with browser hooks." nocase
        $s4 = "Test" nocase
        $s5 = "max-width: 400px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1);" nocase
        $s6 = "user_agent" nocase
        $ind0 = "GetAsyncKeyState" nocase ascii
        $ind1 = "SetWindowsHookEx" nocase ascii
        $ind2 = "credential" nocase ascii
        $ind3 = "hashdump" nocase ascii
        $ind4 = "keylog" nocase ascii
        $ind5 = "lsass" nocase ascii
        $ind6 = "mimikatz" nocase ascii

    condition:
        4 of them
}

rule phantom_venomstrike_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects venomstrike defense evasion behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1027, T1027.013, T1055"
        project = "venomstrike"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "ignore" nocase
        $s1 = "pass" nocase
        $s2 = "password" nocase
        $s3 = "trap_elements_injected" nocase
        $s4 = "utf-8" nocase
        $ind0 = "CreateRemoteThread" nocase ascii
        $ind1 = "VirtualAllocEx" nocase ascii
        $ind2 = "WriteProcessMemory" nocase ascii

    condition:
        4 of them
}

rule phantom_venomstrike_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects venomstrike discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "venomstrike"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $desc0 = "network discovery" nocase
        $desc1 = "network discovery" nocase
        $desc2 = "network discovery" nocase
        $desc3 = "network discovery" nocase

    condition:
        2 of them
}

rule phantom_venomstrike_exfiltration
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects venomstrike exfiltration behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1041"
        project = "venomstrike"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "/exfil.php" nocase
        $s1 = "Phase 2: Analyze exfiltrated credentials with browser hooks." nocase
        $s2 = "path" nocase
        $s3 = "postgresql://{username}:{password}@{random.choice([" nocase
        $s4 = "primary" nocase
        $s5 = "replica" nocase

    condition:
        3 of them
}

rule phantom_venomstrike_persistence
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects venomstrike persistence behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1053, T1547"
        project = "venomstrike"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "   Target OS: Linux (systemd persistence)" nocase
        $s1 = "*/5 * * * * cd ${{INSTALL_DIR}} && /usr/bin/python3 venom_agent.py >> /dev/null 2>&1" nocase
        $s2 = "cron" nocase
        $s3 = "linux" nocase
        $s4 = "systemd" nocase

    condition:
        2 of them
}