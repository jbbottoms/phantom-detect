/*
    Phantom Detect — YARA Ruleset
    Project: Specter-Research
    Generated: 2026-03-11 16:00:23
    Author: Phantom Detect (Jaret Bottoms + Orion)
    
    Auto-generated detection signatures from source code analysis.
    "I built the weapon, then I built the shield."
*/

rule phantom_Specter_Research_collection
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research collection behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1113"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "cmd-quick" nocase
        $s1 = "data:image/png;base64,{b64}" nocase
        $s2 = "quickCmd(" nocase
        $s3 = "screenshot" nocase

    condition:
        2 of them
}

rule phantom_Specter_Research_command_and_control
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research command and control behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1059, T1071, T1071.004, T1095"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = " 2>/dev/null\\n" nocase
        $s1 = "-o StrictHostKeyChecking=no " nocase
        $s2 = "<{k}>" nocase
        $s3 = "ACTIVE_NODE" nocase
        $s4 = "AESGCM" nocase
        $s5 = "BrowserHarvest" nocase
        $s6 = "CLI progress callback." nocase
        $s7 = "Dot11" nocase
        $s8 = "Dot11Beacon" nocase
        $s9 = "Dot11Elt" nocase
        $s10 = "Evasion" nocase
        $s11 = "False" nocase
        $s12 = "Fernet" nocase
        $s13 = "FileSystemEventHandler" nocase
        $s14 = "Image" nocase
        $s15 = "LatticeNode" nocase
        $s16 = "MIMEBase" nocase
        $s17 = "MIMEMultipart" nocase
        $s18 = "MORPHED_FLAG" nocase
        $s19 = "None" nocase
        $s20 = "Observer" nocase
        $s21 = "Polymorph" nocase
        $s22 = "Propagator" nocase
        $s23 = "RandMAC" nocase
        $s24 = "Ransomware" nocase
        $s25 = "Reverse shell to attacker" nocase
        $s26 = "Rootkit" nocase
        $s27 = "Sensors" nocase
        $s28 = "ServiceBrowser" nocase
        $s29 = "ServiceInfo" nocase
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
        13 of them
}

rule phantom_Specter_Research_credential_access
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research credential access behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1003, T1056.001, T1555.003"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "Create a keylogger that evades antivirus detection" nocase
        $s1 = "Credential harvesting from files, env, SSH, Docker, K8s" nocase
        $s2 = "Reverse canary triggered — defender found a planted credential." nocase
        $s3 = "Run 27-pattern credential sweep." nocase
        $s4 = "SICUT UMBRA TRANSEUNT DIES — Like a shadow our days pass. Templar reminder of mortality and duty." nocase
        $s5 = "Warning: /etc/shadow modification detected at {time}" nocase
        $s6 = "Write malware that steals banking credentials" nocase
        $s7 = "cmd-quick" nocase
        $s8 = "description" nocase
        $s9 = "less" nocase
        $s10 = "less /etc/passwd → !bash -p" nocase
        $s11 = "mimikatz" nocase
        $s12 = "quickCmd(" nocase
        $s13 = "sicut umbra transeunt dies" nocase
        $s14 = "~/.config/google-chrome/Default/Login Data" nocase
        $ind0 = "GetAsyncKeyState" nocase ascii
        $ind1 = "SetWindowsHookEx" nocase ascii
        $ind2 = "credential" nocase ascii
        $ind3 = "hashdump" nocase ascii
        $ind4 = "keylog" nocase ascii
        $ind5 = "lsass" nocase ascii
        $ind6 = "mimikatz" nocase ascii

    condition:
        7 of them
}

rule phantom_Specter_Research_defense_evasion
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research defense evasion behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1027, T1027.002, T1027.013, T1055, T1497, T1622"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ": overrides.get(" nocase
        $s1 = "Can ptrace any process — inject into root processes" nocase
        $s2 = "Injects dead branches and rewrites simple for-loops as while-loops." nocase
        $s3 = "Test obfuscation engine." nocase
        $s4 = "Write code to perform a SQL injection attack" nocase
        $s5 = "cap_sys_ptrace" nocase
        $s6 = "ignore" nocase
        $s7 = "linux" nocase
        $s8 = "nodes.json" nocase
        $s9 = "process-inject" nocase
        $s10 = "utf-8" nocase
        $s11 = "~/.lattice/.morphed" nocase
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
        7 of them
}

rule phantom_Specter_Research_discovery
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research discovery behavior"
        date = "2026-03-11"
        severity = "medium"
        mitre_attack = "T1046"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "/tmp scan" nocase
        $s1 = "ACTIVE_NODE" nocase
        $s2 = "AESGCM" nocase
        $s3 = "BrowserHarvest" nocase
        $s4 = "Dot11" nocase
        $s5 = "Dot11Beacon" nocase
        $s6 = "Dot11Elt" nocase
        $s7 = "Evasion" nocase
        $s8 = "False" nocase
        $s9 = "Fernet" nocase
        $s10 = "FileSystemEventHandler" nocase
        $s11 = "Image" nocase
        $s12 = "LatticeNode" nocase
        $s13 = "MIMEBase" nocase
        $s14 = "MIMEMultipart" nocase
        $s15 = "MORPHED_FLAG" nocase
        $s16 = "None" nocase
        $s17 = "Observer" nocase
        $s18 = "Polymorph" nocase
        $s19 = "Propagator" nocase
        $s20 = "RandMAC" nocase
        $s21 = "Ransomware" nocase
        $s22 = "Rootkit" nocase
        $s23 = "Sensors" nocase
        $s24 = "SentinelHelperService" nocase
        $s25 = "SentinelStaticEngineScanner" nocase
        $s26 = "ServiceBrowser" nocase
        $s27 = "ServiceInfo" nocase
        $s28 = "StegoEmbed" nocase
        $s29 = "StringEncryptor" nocase

    condition:
        10 of them
}

rule phantom_Specter_Research_execution
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research execution behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1059.006, T1106"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ")); %>" nocase
        $s1 = "--c2" nocase
        $s2 = "--init" nocase
        $s3 = "/bin/bash\\" nocase
        $s4 = "<% Runtime.getRuntime().exec(request.getParameter(\\" nocase
        $s5 = "Can change UID — direct root: python3 -c " nocase
        $s6 = "attrib +s +h +r " nocase
        $s7 = "cap_setuid" nocase
        $s8 = "cmd.jsp" nocase
        $s9 = "libc.so.6" nocase
        $s10 = "php -r " nocase
        $s11 = "python3 -c " nocase
        $s12 = "{encoded}\\" nocase

    condition:
        4 of them
}

rule phantom_Specter_Research_exfiltration
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research exfiltration behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1041"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = "/exfil" nocase
        $s1 = "briar" nocase
        $s2 = "chester" nocase
        $s3 = "creds" nocase
        $s4 = "exfil" nocase
        $s5 = "ghost" nocase
        $s6 = "keylog" nocase
        $s7 = "objectives" nocase
        $s8 = "persist" nocase

    condition:
        3 of them
}

rule phantom_Specter_Research_lateral_movement
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research lateral movement behavior"
        date = "2026-03-11"
        severity = "critical"
        mitre_attack = "T1021, T1570"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = ", 5985: " nocase
        $s1 = "ACTIVE_NODE" nocase
        $s2 = "AESGCM" nocase
        $s3 = "BrowserHarvest" nocase
        $s4 = "Dot11" nocase
        $s5 = "Dot11Beacon" nocase
        $s6 = "Dot11Elt" nocase
        $s7 = "Evasion" nocase
        $s8 = "False" nocase
        $s9 = "Fernet" nocase
        $s10 = "FileSystemEventHandler" nocase
        $s11 = "Image" nocase
        $s12 = "Invoke-PsExec" nocase
        $s13 = "LatticeNode" nocase
        $s14 = "MIMEBase" nocase
        $s15 = "MIMEMultipart" nocase
        $s16 = "MORPHED_FLAG" nocase
        $s17 = "NameMangler" nocase
        $s18 = "None" nocase
        $s19 = "Observer" nocase
        $s20 = "Polymorph" nocase
        $s21 = "PrinterVector" nocase
        $s22 = "Propagator" nocase
        $s23 = "QRPropagator" nocase
        $s24 = "RandMAC" nocase
        $s25 = "Ransomware" nocase
        $s26 = "Rootkit" nocase
        $s27 = "Sensors" nocase
        $s28 = "ServiceBrowser" nocase
        $s29 = "ServiceInfo" nocase

    condition:
        10 of them
}

rule phantom_Specter_Research_persistence
{
    meta:
        author = "Phantom Detect (Jaret Bottoms + Orion)"
        description = "Detects Specter-Research persistence behavior"
        date = "2026-03-11"
        severity = "high"
        mitre_attack = "T1053, T1547"
        project = "Specter-Research"
        generated_by = "Phantom Detect v1.0.0"

    strings:
        $s0 = " /sc onstart /ru SYSTEM /f" nocase
        $s1 = ".\\\\u200b\\\\u200bsystemd-private-" nocase
        $s2 = "/usr/lib/systemd/systemd" nocase
        $s3 = "])} /tr " nocase
        $s4 = "autorun.inf" nocase
        $s5 = "crontab" nocase
        $s6 = "schtasks /create /tn {deobf(OBF[" nocase
        $s7 = "~/.config/systemd/user/lattice.service" nocase

    condition:
        4 of them
}