rule Suspicious_Shell_Command {
    meta:
        description = "Detects suspicious shell commands"
        author = "Sentinel EDR Team"
        date = "2024/01/06"
        os = "linux"
        category = "process_creation"
        severity = "medium"
    strings:
        $a = "wget"
        $b = "curl"
        $c = "| bash"
        $d = "nc -e"
    condition:
        filesize < 500KB and ($a or $b) and ($c or $d)
}
