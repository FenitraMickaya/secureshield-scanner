/*
    lab_rules.yar — Règles YARA pour banc de test autorisé
    Cible : reverse shell bash + persistance cron/bashrc + auto-destruction
*/

rule Linux_Reverse_Shell_Bash {
    meta:
        author      = "lab"
        description = "Reverse shell bash via /dev/tcp + persistance + auto-destruction"
        severity    = "high"
        score       = 90

    strings:
        $tcp_dev      = "/dev/tcp/"                     ascii
        $tcp_exec     = "exec 9<>"                      ascii
        $tcp_bash_i   = "exec /bin/bash -i"             ascii
        $tcp_redir    = "<&9 >&9"                       ascii

        $per_reboot   = "@reboot"                       ascii
        $per_crontab  = "crontab -l"                    ascii
        $per_bashrc   = ".bashrc"                       ascii

        $anti_self    = "rm -f"                         ascii
        $anti_readlnk = "readlink -f"                   ascii
        $anti_disown  = "disown"                        ascii

        $dmg_tmp      = "rm -rf /tmp"                   ascii
        $dmg_pkill    = "pkill -f"                      ascii

        $net_ip       = /(192\.168|10\.0|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}/

    condition:
        uint32(0) != 0x464c457f and
        filesize < 100KB and
        2 of ($tcp_*) and
        1 of ($per_*) and
        1 of ($anti_*) and
        1 of ($dmg_*) and
        $net_ip
}

rule Batch_Reverse_Shell_Windows {
    meta:
        author      = "lab"
        description = "Batch obfusqué -> PowerShell reverse shell + Run key + self-delete"
        severity    = "high"
        score       = 95

    strings:
        $ps_invoke    = "Invoke-Expression"             ascii nocase
        $ps_iex       = "iex"                           ascii nocase
        $ps_client    = "Net.Sockets.TCPClient"         ascii nocase
        $ps_bypass    = "bypass"                        ascii nocase

        $win_runkey   = "CurrentVersion\\Run"           ascii nocase
        $win_taskkill = "taskkill /f"                   ascii nocase
        $win_selfdel  = "%~f0"                          ascii nocase
        $win_replace  = "%cmd"                          ascii

        $net_ip       = /192\.168\.[0-9]{1,3}\.[0-9]{1,3}/
        $net_port     = /:4[0-9]{3}/

    condition:
        filesize < 64KB and
        2 of ($ps_*) and
        2 of ($win_*) and
        $net_ip and
        $net_port
}

rule Bash_Obfuscation_Noise {
    meta:
        author      = "lab"
        description = "Bruit de variables + détachement — indicateur faible, combinable"
        severity    = "low"
        score       = 30

    strings:
        $noise_eq     = "a=1"                           ascii
        $noise_eq2    = "b=2"                           ascii
        $detach       = "disown"                        ascii
        $nohup        = "nohup "                        ascii

    condition:
        filesize < 20KB and
        2 of them
}