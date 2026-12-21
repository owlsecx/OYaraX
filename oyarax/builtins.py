from __future__ import annotations

from typing import List, Optional

from .rulemodel import Rule
from .ruleparser import parse_rules

BUILTIN_RULES = r'''
// ─────────────────────────── file-type helpers (private) ───────────
private rule IsPE : filetype {
    meta:
        description = "PE executable (MZ + PE header)"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}

private rule IsELF : filetype {
    meta:
        description = "ELF executable"
    condition:
        uint32(0) == 0x464C457F
}

private rule IsScriptLike : filetype {
    meta:
        description = "Text-ish file small enough to be a script"
    condition:
        filesize < 5MB and not IsPE and not IsELF
}

// ─────────────────────────── informational type markers ───────────
rule DEMO_PE_Executable : filetype pe {
    meta:
        severity    = "info"
        description = "Windows PE executable/DLL detected by magic bytes"
        demo        = true
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0 and IsPE
}

rule DEMO_ELF_Executable : filetype elf {
    meta:
        severity    = "info"
        description = "Linux ELF binary detected by magic bytes"
        demo        = true
    strings:
        $elf = { 7F 45 4C 46 (01|02) (01|02) }
    condition:
        $elf at 0
}

rule DEMO_Packer_UPX : packer {
    meta:
        severity    = "medium"
        description = "UPX packer section names / marker in executable"
        demo        = true
    strings:
        $s1 = "UPX0"
        $s2 = "UPX1"
        $s3 = "UPX!"
        $s4 = "$Info: This file is packed with the UPX"
    condition:
        (IsPE or IsELF) and 2 of them
}


rule DEMO_High_Entropy_Executable : packer entropy {
    meta:
        severity    = "medium"
        description = "Executable with very high overall entropy — likely packed or encrypted"
        demo        = true
    condition:
        (IsPE or IsELF) and entropy >= 7.4
}

// ─────────────────────────── webshells ───────────
rule DEMO_Webshell_PHP_Eval_Decode : webshell php {
    meta:
        severity    = "high"
        description = "PHP eval() of decoded/obfuscated input — classic webshell pattern"
        demo        = true
    strings:
        $php  = "<?php" nocase
        $e1   = /eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|strrev)\s*\(/i
        $e2   = /assert\s*\(\s*(base64_decode|\$_(POST|GET|REQUEST|COOKIE))/i
        $e3   = /eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)/i
    condition:
        IsScriptLike and any of ($e*) and ($php or extension == "php")
}

rule DEMO_Webshell_PHP_Command_Exec : webshell php {
    meta:
        severity    = "high"
        description = "PHP passes request parameters straight into OS command functions"
        demo        = true
    strings:
        $f = /(system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i
        $b = /`\s*\$_(GET|POST|REQUEST)\[/
    condition:
        IsScriptLike and any of them
}

rule DEMO_Webshell_PHP_Preg_Replace_E : webshell php {
    meta:
        severity    = "high"
        description = "preg_replace with /e modifier on user input (code execution)"
        demo        = true
    strings:
        $p = /preg_replace\s*\(\s*["'].{1,64}\/e["']\s*,\s*\$_(GET|POST|REQUEST)/i
    condition:
        IsScriptLike and $p
}

rule DEMO_Webshell_PHP_Obfuscation_Blob : webshell php obfuscation {
    meta:
        severity    = "medium"
        description = "Large base64 blob combined with a decode function in PHP"
        demo        = true
    strings:
        $php  = "<?php" nocase
        $dec  = /(base64_decode|gzinflate|str_rot13)\s*\(/i
        $blob = /[A-Za-z0-9+\/]{400,}={0,2}/
    condition:
        IsScriptLike and $php and $dec and $blob
}


rule DEMO_Webshell_ASPX_Eval : webshell aspx {
    meta:
        severity    = "high"
        description = "ASP/ASPX eval/execute of Request input"
        demo        = true
    strings:
        $a = /eval\s*\(\s*Request(\.Item)?\s*[\[\(]/i
        $b = /Execute\s*\(?\s*Request\s*\(/i
    condition:
        IsScriptLike and any of them
}

rule DEMO_Webshell_Known_Names : webshell {
    meta:
        severity    = "high"
        description = "Strings from well-known public webshells (c99, r57, WSO, b374k, China Chopper)"
        demo        = true
    strings:
        $a = "c99shell" nocase
        $b = "r57shell" nocase
        $c = "WSO " fullword
        $d = "b374k" nocase
        $e = /<%@\s*Page\s+Language="Jscript"%><%eval\(Request\.Item\[/i
        $f = "FilesMan"
    condition:
        IsScriptLike and any of them
}

// ─────────────────────────── reverse shells ───────────
rule DEMO_ReverseShell_Bash_DevTcp : reverseshell linux {
    meta:
        severity    = "critical"
        description = "Bash reverse shell via /dev/tcp redirection"
        demo        = true
    strings:
        $a = /(bash|sh)\s+-i\s*>&\s*\/dev\/tcp\/[0-9A-Za-z.\-]+\/\d+/
        $b = /exec\s+\d+<>\/dev\/tcp\//
        $c = /0>&1/
    condition:
        $a or ($b and $c)
}

rule DEMO_ReverseShell_Netcat : reverseshell {
    meta:
        severity    = "high"
        description = "Netcat/ncat spawning a shell (-e) or FIFO relay"
        demo        = true
    strings:
        $a = /\bnc(at)?(\.exe)?\s+(-[a-z]*\s+)*-e\s+\/?(bin\/)?(ba)?sh/
        $b = /\bnc(at)?\s.*-e\s+cmd(\.exe)?/i
        $c = /mkfifo\s+\/tmp\/\w+.{0,40}\|\s*nc\s/
        $d = /rm\s+\/tmp\/f;mkfifo\s+\/tmp\/f/
    condition:
        any of them
}

rule DEMO_ReverseShell_Python : reverseshell python {
    meta:
        severity    = "high"
        description = "Python socket + dup2 + spawned shell (one-liner reverse shell)"
        demo        = true
    strings:
        $s  = "socket.socket(" nocase
        $c  = ".connect((" 
        $d  = "os.dup2("
        $p1 = /pty\.spawn\(\s*["']\/bin\/(ba)?sh/
        $p2 = /subprocess\.call\(\s*\[\s*["']\/bin\/(ba)?sh["']\s*,\s*["']-i/
    condition:
        $s and $c and $d and any of ($p*)
}

rule DEMO_ReverseShell_Perl_Ruby_PHP : reverseshell {
    meta:
        severity    = "high"
        description = "Perl/Ruby/PHP one-liner reverse shells"
        demo        = true
    strings:
        $perl = /perl\s+-e\s+.{0,40}use\s+Socket;.{0,200}exec\(\s*["']\/bin\/(ba)?sh/
        $ruby = /TCPSocket\.(new|open)\(.{0,120}exec\s+sprintf\(/
        $php  = /fsockopen\(.{0,80}\)\s*;\s*(exec|shell_exec|system|passthru|proc_open)\(\s*["']\/bin\/(ba)?sh/
    condition:
        any of them
}

rule DEMO_ReverseShell_PowerShell_TCP : reverseshell powershell windows {
    meta:
        severity    = "critical"
        description = "PowerShell TCPClient reverse shell (Nishang-style)"
        demo        = true
    strings:
        $a = "System.Net.Sockets.TCPClient" nocase
        $b = "GetStream()" nocase
        $c = "iex" nocase fullword
        $d = "Invoke-Expression" nocase
        $e = ".Write($sendbyte" nocase
    condition:
        $a and $b and ($c or $d or $e)
}

// ─────────────────────────── PowerShell abuse ───────────
rule DEMO_PowerShell_Encoded_Command : powershell windows {
    meta:
        severity    = "high"
        description = "PowerShell started with -EncodedCommand and hidden/bypass flags"
        demo        = true
    strings:
        $ps  = "powershell" nocase
        $enc = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/i
        $byp = /-(ep|exec(utionpolicy)?)\s+bypass/i
        $hid = /-w(indowstyle)?\s+h(idden)?\b/i
        $nop = /-nop(rofile)?\b/i
    condition:
        $ps and $enc and 1 of ($byp, $hid, $nop)
}

rule DEMO_PowerShell_Download_Cradle : powershell windows downloader {
    meta:
        severity    = "high"
        description = "PowerShell download-and-execute cradle"
        demo        = true
    strings:
        $d1 = "DownloadString(" nocase
        $d2 = "DownloadFile(" nocase
        $d3 = "Invoke-WebRequest" nocase
        $d4 = "Net.WebClient" nocase
        $x1 = /\b(IEX|Invoke-Expression)\b/i
        $x2 = "Start-Process" nocase
    condition:
        any of ($d*) and any of ($x*)
}

rule DEMO_PowerShell_AMSI_Bypass : powershell windows evasion {
    meta:
        severity    = "critical"
        description = "Known AMSI bypass strings"
        demo        = true
    strings:
        $a = "AmsiUtils" nocase
        $b = "amsiInitFailed" nocase
        $c = "AmsiScanBuffer" nocase
    condition:
        2 of them
}

rule DEMO_PowerShell_Mimikatz_Invoke : powershell credential {
    meta:
        severity    = "critical"
        description = "Credential dumping tool strings (Mimikatz / Invoke-Mimikatz)"
        demo        = true
    strings:
        $a = "Invoke-Mimikatz" nocase
        $b = "sekurlsa::logonpasswords" nocase
        $c = "gentilkiwi" nocase
        $d = "mimikatz" nocase wide ascii
        $e = "lsadump::sam" nocase
    condition:
        2 of them
}

// ─────────────────────────── Linux persistence / droppers ───────────
rule DEMO_Linux_Curl_Pipe_Shell : downloader linux {
    meta:
        severity    = "medium"
        description = "Downloads a remote script and pipes it to a shell"
        demo        = true
    strings:
        $a = /(curl|wget)\s+[^\n|]{0,200}https?:\/\/[^\s|]+[^\n]{0,60}\|\s*(sudo\s+)?(ba)?sh\b/
        $b = /(curl|wget)\s+-[a-zA-Z]*O?-?\s*[^\n]{0,200}\|\s*python[23]?\s+-/
    condition:
        IsScriptLike and any of them
}

rule DEMO_Linux_Persistence_Cron_Rc : persistence linux {
    meta:
        severity    = "medium"
        description = "Writes into cron / rc.local / systemd / authorized_keys from a script"
        demo        = true
    strings:
        $a = /echo\s+.{1,200}>>\s*\/etc\/(crontab|rc\.local)/
        $b = /\(crontab\s+-l.{0,40};\s*echo\s+/
        $c = /echo\s+["']?ssh-(rsa|ed25519)\s+[A-Za-z0-9+\/]{40,}.{0,120}>>\s*\S*authorized_keys/
        $d = /systemctl\s+enable\s+[\w.-]+\s*;?\s*systemctl\s+start/
    condition:
        IsScriptLike and any of them
}

rule DEMO_Linux_Log_Wipe : antiforensics linux {
    meta:
        severity    = "high"
        description = "Clearing shell history or system logs (anti-forensics)"
        demo        = true
    strings:
        $a = /history\s+-c\s*(;|&&)/
        $b = /(>|cat\s+\/dev\/null\s*>)\s*\/var\/log\/(wtmp|btmp|lastlog|auth\.log|secure)/
        $c = /unset\s+HISTFILE/
        $d = /export\s+HISTFILESIZE=0/
        $e = /shred\s+-[a-z]*u[a-z]*\s+\/var\/log/
    condition:
        2 of them
}

rule DEMO_CryptoMiner_Strings : miner {
    meta:
        severity    = "high"
        description = "Cryptocurrency miner configuration / pool strings"
        demo        = true
    strings:
        $a = "stratum+tcp://" nocase
        $b = "stratum+ssl://" nocase
        $c = "xmrig" nocase fullword
        $d = "\"donate-level\""
        $e = /pool\.(minexmr|supportxmr|hashvault)\.(com|pro)/i
        $f = "cryptonight" nocase
    condition:
        2 of them
}

// ─────────────────────────── generic suspicious / known bad strings ───────────
rule DEMO_Suspicious_Windows_API_Injection : injection windows {
    meta:
        severity    = "medium"
        description = "Classic process-injection API triad inside a PE"
        demo        = true
    strings:
        $a = "VirtualAllocEx"
        $b = "WriteProcessMemory"
        $c = "CreateRemoteThread"
        $d = "NtUnmapViewOfSection"
        $e = "QueueUserAPC"
    condition:
        IsPE and 3 of them
}

rule DEMO_Suspicious_Keylogger_API : spyware windows {
    meta:
        severity    = "medium"
        description = "Keyboard hooking / polling APIs typical of keyloggers"
        demo        = true
    strings:
        $a = "SetWindowsHookExA"
        $b = "SetWindowsHookExW"
        $c = "GetAsyncKeyState"
        $d = "GetKeyboardState"
        $e = "WH_KEYBOARD_LL"
    condition:
        IsPE and 2 of them
}

rule DEMO_Ransom_Note_Strings : ransomware {
    meta:
        severity    = "critical"
        description = "Typical ransom-note wording"
        demo        = true
    strings:
        $a = "your files have been encrypted" nocase
        $b = "all your files are encrypted" nocase
        $c = /pay\s+.{0,40}(bitcoin|btc|monero|xmr)/i
        $d = "decrypt" nocase
        $e = ".onion" nocase
        $f = "vssadmin delete shadows" nocase
    condition:
        (($a or $b) and 2 of ($c, $d, $e)) or $f
}

rule DEMO_Shadow_Copy_Deletion : ransomware windows {
    meta:
        severity    = "critical"
        description = "Deleting volume shadow copies / disabling recovery"
        demo        = true
    strings:
        $a = /vssadmin(\.exe)?\s+delete\s+shadows/i
        $b = /wmic(\.exe)?\s+shadowcopy\s+delete/i
        $c = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/i
        $d = /wbadmin(\.exe)?\s+delete\s+catalog/i
    condition:
        any of them
}

rule DEMO_Office_Macro_AutoExec : document macro {
    meta:
        severity    = "medium"
        description = "Office document with auto-exec VBA macro and shell/download calls"
        demo        = true
    strings:
        $ole  = { D0 CF 11 E0 A1 B1 1A E1 }
        $auto = /(AutoOpen|Document_Open|Workbook_Open|Auto_Open)/
        $sh1  = "Shell(" nocase
        $sh2  = "WScript.Shell" nocase
        $sh3  = "URLDownloadToFile" nocase
        $vba  = "VBA" wide ascii
    condition:
        ($ole at 0 or magic contains "ZIP") and $auto and any of ($sh*)
}

rule DEMO_PDF_JavaScript_Launch : document pdf {
    meta:
        severity    = "medium"
        description = "PDF containing JavaScript plus auto-action or Launch"
        demo        = true
    strings:
        $pdf = "%PDF-"
        $js1 = "/JavaScript"
        $js2 = "/JS"
        $act = "/OpenAction"
        $aa  = "/AA"
        $lau = "/Launch"
    condition:
        $pdf at 0 and any of ($js*) and any of ($act, $aa, $lau)
}

rule DEMO_EICAR_Test_File : test {
    meta:
        severity    = "high"
        description = "EICAR anti-malware test string (harmless test file)"
        demo        = true
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar in (0..128)
}

rule DEMO_Private_Key_Material : secrets crypto {
    meta:
        severity    = "low"
        description = "Unencrypted private key block in a file (exposure, not malware)"
        demo        = true
    strings:
        $a = /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/
        $enc = "ENCRYPTED"
    condition:
        $a and not $enc and filesize < 64KB
}

rule DEMO_Embedded_PE_In_NonPE : dropper {
    meta:
        severity    = "medium"
        description = "A second MZ/PE header embedded deeper inside a file (dropper / carrier)"
        demo        = true
    strings:
        $mz = { 4D 5A [58] ?? ?? ?? ?? }
        $pe = "This program cannot be run in DOS mode"
    condition:
        #pe >= 1 and @pe[1] > 1024 and not ($mz at 0)
}
'''

_BUILTIN_CACHE: Optional[List[Rule]] = None

def builtin_rules() -> List[Rule]:
    """Parse (once) and return the built-in demo rules."""
    global _BUILTIN_CACHE
    if _BUILTIN_CACHE is None:
        _BUILTIN_CACHE = parse_rules(BUILTIN_RULES, "<builtin>", builtin=True)
    return _BUILTIN_CACHE

SAMPLE_RULE_TEMPLATE = r'''// OYaraX rule file (.oyx) — compact, YARA-inspired syntax
// Comments: // line   /* block */
// include "other.oyx"

rule Example_Webshell_Eval : webshell php {
    meta:
        author      = "you"
        severity    = "high"          // critical | high | medium | low | info
        description = "eval of base64-decoded data"
    strings:
        $php  = "<?php" nocase
        $eval = /eval\s*\(\s*base64_decode/i
        $hex  = { 65 76 61 6C ?? 28 }     // "eval?(" with one wildcard byte
    condition:
        $php and ($eval or $hex) and filesize < 1MB
}

rule Example_Header_Check {
    meta:
        severity    = "info"
        description = "PE executable with high entropy"
    condition:
        uint16(0) == 0x5A4D and entropy > 7.0
}
'''
