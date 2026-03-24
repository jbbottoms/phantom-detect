/*
    Phantom Detect — YARA Ruleset
    Project: briar
    Generated: 2026-03-11 15:58:27
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_briar_collection
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar collection behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1113"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "cmd-quick" nocase
        $s1 = "quickCmd(" nocase

    condition:
        2 of them
}

rule phantom_briar_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar command and control behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1059, T1071, T1071.004, T1095"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = " 2>/dev/null\\n" nocase
        $s1 = "-o StrictHostKeyChecking=no " nocase
        $s2 = "Reverse shell to attacker" nocase
        $s3 = "beacon_metadata" nocase
        $ind0 = "/dev/tcp" nocase ascii
        $ind1 = "TXT record" nocase ascii
        $ind2 = "bash -i" nocase ascii
        $ind3 = "beacon" nocase ascii
        $ind4 = "callback" nocase ascii
        $ind5 = "check_in" nocase ascii
        $ind6 = "dns_exfil" nocase ascii
        $ind7 = "dns_tunnel" nocase ascii
        $ind8 = "heartbeat" nocase ascii
        $ind9 = "reverse" nocase ascii
        $ind10 = "shell" nocase ascii

    condition:
        5 of them
}

rule phantom_briar_credential_access
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar credential access behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1003, T1056.001"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "Credential harvesting from files, env, SSH, Docker, K8s" nocase
        $s1 = "Reverse canary triggered — defender found a planted credential." nocase
        $s2 = "Run 27-pattern credential sweep." nocase
        $s3 = "Warning: /etc/shadow modification detected at {time}" nocase
        $s4 = "cmd-quick" nocase
        $s5 = "description" nocase
        $s6 = "less" nocase
        $s7 = "less /etc/passwd → !bash -p" nocase
        $s8 = "mimikatz" nocase
        $s9 = "quickCmd(" nocase
        $ind0 = "GetAsyncKeyState" nocase ascii
        $ind1 = "SetWindowsHookEx" nocase ascii
        $ind2 = "credential" nocase ascii
        $ind3 = "hashdump" nocase ascii
        $ind4 = "keylog" nocase ascii
        $ind5 = "lsass" nocase ascii
        $ind6 = "mimikatz" nocase ascii

    condition:
        5 of them
}

rule phantom_briar_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar defense evasion behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1027, T1027.002, T1027.013, T1055, T1497, T1622"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ": overrides.get(" nocase
        $s1 = "Can ptrace any process — inject into root processes" nocase
        $s2 = "Test obfuscation engine." nocase
        $s3 = "cap_sys_ptrace" nocase
        $s4 = "linux" nocase
        $s5 = "nodes.json" nocase
        $s6 = "process-inject" nocase
        $ind0 = "CreateRemoteThread" nocase ascii
        $ind1 = "IsDebuggerPresent" nocase ascii
        $ind2 = "VirtualAllocEx" nocase ascii
        $ind3 = "WriteProcessMemory" nocase ascii
        $ind4 = "anti_debug" nocase ascii
        $ind5 = "ptrace" nocase ascii
        $ind6 = "sandbox" nocase ascii
        $ind7 = "virtualbox" nocase ascii
        $ind8 = "vm_detect" nocase ascii
        $ind9 = "vmware" nocase ascii

    condition:
        5 of them
}

rule phantom_briar_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "/tmp scan" nocase
        $s1 = "SentinelHelperService" nocase
        $s2 = "SentinelStaticEngineScanner" nocase
        $s3 = "exists" nocase
        $s4 = "nmap" nocase
        $s5 = "nmap --interactive → !bash -p (old versions)" nocase
        $s6 = "path" nocase
        $s7 = "reconnecting..." nocase
        $s8 = "source" nocase
        $s9 = "stealth-recon" nocase

    condition:
        3 of them
}

rule phantom_briar_execution
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar execution behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1059.006, T1106"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ")); %>" nocase
        $s1 = "/bin/bash\\" nocase
        $s2 = "<% Runtime.getRuntime().exec(request.getParameter(\\" nocase
        $s3 = "Can change UID — direct root: python3 -c " nocase
        $s4 = "cap_setuid" nocase
        $s5 = "cmd.jsp" nocase
        $s6 = "libc.so.6" nocase
        $s7 = "php -r " nocase
        $s8 = "python3 -c " nocase
        $s9 = "{encoded}\\" nocase

    condition:
        3 of them
}

rule phantom_briar_exfiltration
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar exfiltration behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1041"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "briar" nocase
        $s1 = "chester" nocase
        $s2 = "creds" nocase
        $s3 = "exfil" nocase
        $s4 = "ghost" nocase
        $s5 = "objectives" nocase
        $s6 = "persist" nocase

    condition:
        3 of them
}

rule phantom_briar_lateral_movement
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar lateral movement behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1021, T1570"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ", 5985: " nocase
        $s1 = "Invoke-PsExec" nocase
        $s2 = "PrinterVector" nocase
        $s3 = "QRPropagator" nocase
        $s4 = "amqp" nocase
        $s5 = "classes" nocase
        $s6 = "cmd-quick" nocase
        $s7 = "postgresql" nocase
        $s8 = "quickCmd(" nocase
        $s9 = "wmic printer get Name,DriverName,PortName /format:csv" nocase

    condition:
        3 of them
}

rule phantom_briar_persistence
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects briar persistence behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1053, T1547"
        project = "briar"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ".\\\\u200b\\\\u200bsystemd-private-" nocase
        $s1 = "/usr/lib/systemd/systemd" nocase
        $s2 = "crontab" nocase

    condition:
        3 of them
}