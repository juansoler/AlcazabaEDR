rule sentinel_suspicious_powershell {
    meta:
        description = "Detects suspicious patterns in PowerShell scripts"
        author = "Sentinel EDR"
        severity = "high"
        falsepositive = "Legitimate PowerShell scripts with base64"
    
    strings:
        // ✅ OPTIMIZED: Regex with upper bound (max 500 bytes) to prevent too many matches
        $b64 = /[A-Za-z0-9+\/]{100,500}={0,2}/
        // ✅ OPTIMIZED: Longer string with context (5 bytes minimum)
        $obfuscation = "${env:" nocase
        $ps_download = "DownloadString" nocase
        $ps_execute = "Invoke-Expression" nocase
        // ✅ OPTIMIZED: Added anchor string for fast initial matching
        $ps_path = "powershell.exe"
        
    condition:
        // ✅ OPTIMIZED: Quick filesize check first for short-circuit evaluation
        filesize < 1MB and
        $ps_path and 
        ($b64 at 0) and 
        ($ps_download or $ps_execute or $obfuscation)
}

rule sentinel_ransomware_extension {
    meta:
        description = "Detects typical ransomware file extensions"
        author = "Sentinel EDR"
        severity = "critical"
        
    strings:
        // ✅ OPTIMIZED: Longer context strings to reduce false positives
        $encrypted_file = "_encrypted.txt" nocase
        $locked_file = "_files_locked.txt" nocase
        $ransom_note = "RANSOM_NOTE" nocase
        $decrypt_instructions = "DECRYPT_INSTRUCTIONS.txt" nocase
        $how_to_recover = "HOW_TO_RECOVER_FILES.txt" nocase
        
    condition:
        // ✅ OPTIMIZED: Filesize check to limit scan scope
        any of ($*) and filesize < 10MB
}
