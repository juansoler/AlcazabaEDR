rule SUSP_PowerShell_Obfuscated_Generic_Jan26 {
   meta:
      description = "Detects suspicious patterns in PowerShell scripts"
      author = "Sentinel EDR"
      date = "2026-01-07"
      reference = "Internal Research"
      score = 80
      falsepositive = "Legitimate PowerShell scripts with base64"

   strings:
      // Highly specific strings (regex might be specific enough, but let's label it s1 for now as it's a pattern)
      $s1 = /[A-Za-z0-9+\/]{100,500}={0,2}/
      // Grouped strings
      $s2 = "${env:" nocase
      $s3 = "DownloadString" nocase
      $s4 = "Invoke-Expression" nocase
      // Auxiliary strings
      $a1 = "powershell.exe"

   condition:
      filesize < 1MB 
      and $a1 
      and ($s1 at 0)
      and (
          $s2 
          or $s3 
          or $s4
      )
}

rule MAL_Ransomware_Note_Extensions_Generic_Jan26 {
   meta:
      description = "Detects typical ransomware file extensions"
      author = "Sentinel EDR"
      date = "2026-01-07"
      reference = "Internal Research"
      score = 100

   strings:
      // Grouped strings
      $s1 = "_encrypted.txt" nocase
      $s2 = "_files_locked.txt" nocase
      $s3 = "RANSOM_NOTE" nocase
      $s4 = "DECRYPT_INSTRUCTIONS.txt" nocase
      $s5 = "HOW_TO_RECOVER_FILES.txt" nocase

   condition:
      filesize < 10MB
      and any of ($s*)
}
