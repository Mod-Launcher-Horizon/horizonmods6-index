// Strings that a game mod has no reason to carry. A match is a note for the reviewer, never a block by itself: add a rule only
// with a reason a reviewer can act on.
rule Discord_Token_Files {
  strings:
    $a = "discord\\Local Storage\\leveldb" ascii wide nocase
    $b = "discordcanary\\Local Storage" ascii wide nocase
    $c = "discordptb\\Local Storage" ascii wide nocase
  condition: any of them
}
rule Browser_Password_Files {
  strings:
    $a = "User Data\\Default\\Login Data" ascii wide nocase
    $b = "User Data\\Local State" ascii wide nocase
    $k = "key4.db" ascii wide nocase
    $l = "logins.json" ascii wide nocase
  condition: $a or $b or ($k and $l)
}
rule Crypto_Wallet_Files {
  strings:
    $a = "wallet.dat" ascii wide nocase
    $b = "exodus.wallet" ascii wide nocase
    $c = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
  condition: any of them
}
rule Data_Sent_To_Chat_Service {
  strings:
    $a = "discord.com/api/webhooks/" ascii wide nocase
    $b = "discordapp.com/api/webhooks/" ascii wide nocase
    $c = "api.telegram.org/bot" ascii wide nocase
  condition: any of them
}
rule Hidden_PowerShell {
  strings:
    $p = "powershell" ascii wide nocase
    $a = "-EncodedCommand" ascii wide nocase
    $b = "DownloadString(" ascii wide nocase
    $c = "-WindowStyle Hidden" ascii wide nocase
    $d = "FromBase64String" ascii wide nocase
  condition: $p and any of ($a, $b, $c, $d)
}
rule Turns_Off_Protection {
  strings:
    $a = "Add-MpPreference" ascii wide nocase
    $b = "DisableRealtimeMonitoring" ascii wide nocase
    $v = "vssadmin" ascii wide nocase
    $d = "delete shadows" ascii wide nocase
  condition: $a or $b or ($v and $d)
}
rule Starts_With_Windows {
  strings:
    $a = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
    $b = "Start Menu\\Programs\\Startup" ascii wide nocase
  condition: any of them
}
