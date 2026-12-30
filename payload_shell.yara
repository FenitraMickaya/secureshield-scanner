rule Linux_Reverse_Shell_Bash
{
    meta:
        author      = "lab"
        description = "Reverse shell bash via /dev/tcp + persistance cron + auto-destruction"
        score       = 90
    strings:
        $tcp1 = "/dev/tcp/" ascii
        $tcp2 = "exec 9<>" ascii
        $tcp3 = "exec /bin/bash -i" ascii
        $tcp4 = "<&9 >&9" ascii
        $per1 = "@reboot" ascii
        $per2 = "crontab -l" ascii
        $per3 = ".bashrc" ascii
        $anti1 = "rm -f \"$SELF\"" ascii
        $anti2 = "readlink -f" ascii
        $anti3 = "disown" ascii
        $dmg1 = "rm -rf /tmp" ascii
        $dmg2 = "pkill -f" ascii
        $ips  = /(192\.168|10)\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/
    condition:
        uint32(0) != 0x464c457f and      // pas un binaire ELF
        filesize < 100KB and
        2 of ($tcp*) and 1 of ($per*) and 1 of ($anti*) and 1 of ($dmg*)
}

rule Batch_Reverse_Shell_Windows
{
    meta:
        description = "Batch Windows -> PowerShell reverse shell obfusqué"
    strings:
        $a = "powershell" nocase ascii
        $b = "TCPClient" ascii
        $c = "\\Run" ascii
        $d = "del \"%~f0\"" ascii
        $e = /-replace +'%cmd[0-9]%'/
    condition:
        filesize < 64KB and
        $a and 2 of ($b,$c,$d,$e)
}
