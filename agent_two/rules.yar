/*
   MARS rule set. These rules scan the text of the evidence summary, not the sample itself. The
   sample, its memory and its dropped files are scanned by CAPE; those hits are read from the report
   by yara_scan.cape_yara().

   The summary is written as one line per item, with the kind and the recorded actions in front:
       file write: C:\Users\...\Temp\a.exe
       registry read,write: HKEY_CURRENT_USER\...\Run\Updater
       command: schtasks /create ...
       signature: network_multiple_direct_ip
   A rule can therefore ask for a write and ignore a read. Matches are shown to the analyst as
   supporting information; ATT&CK techniques are decided by agent_five/techniques.json.
*/

rule Run_Key_Value_Written
{
    meta:
        description = "A value was written under a Run or RunOnce key"
        technique = "T1547.001"
    strings:
        $a = /registry [a-z,]*(write|create)[a-z,]*: [^\n]*\\CurrentVersion\\Run(Once)?\\[^\n]+/ nocase
    condition:
        $a
}

rule Startup_Folder_File_Written
{
    meta:
        description = "A file was written to a Startup folder"
        technique = "T1547.001"
    strings:
        $a = /file [a-z,]*write[a-z,]*: [^\n]*\\Start Menu\\Programs\\Startup\\[^\n]+/ nocase
    condition:
        $a
}

rule Executable_Written_To_Temp
{
    meta:
        description = "An executable or library was written to a Temp folder"
    strings:
        $a = /file [a-z,]*write[a-z,]*: [^\n]*\\Temp\\[^\n]{1,80}\.(exe|dll|ocx|scr)\n/ nocase
    condition:
        $a
}

rule Scheduled_Task_Created
{
    meta:
        description = "schtasks was used to create a task"
        technique = "T1053.005"
    strings:
        $a = /command: [^\n]*schtasks(\.exe)?"?\s[^\n]{0,80}\/create/ nocase
    condition:
        $a
}

rule Shadow_Copies_Deleted
{
    meta:
        description = "Volume shadow copies were deleted or boot recovery was disabled"
        technique = "T1490"
    strings:
        $a = /command: [^\n]*vssadmin(\.exe)?"?\s[^\n]{0,40}delete\s+shadows/ nocase
        $b = /command: [^\n]*shadowcopy\s+delete/ nocase
        $c = /command: [^\n]*recoveryenabled\s+no/ nocase
    condition:
        any of them
}

rule Defender_Settings_Changed
{
    meta:
        description = "Windows Defender was switched off or given exclusions"
        technique = "T1685"
    strings:
        $a = /registry [a-z,]*(write|create)[a-z,]*: [^\n]*(DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring)/ nocase
        $b = /command: [^\n]*(Add|Set)-MpPreference/ nocase
    condition:
        any of them
}

rule Browser_Credential_Store_Opened
{
    meta:
        description = "A browser password or cookie database was opened"
        technique = "T1555.003"
    strings:
        $a = /file [a-z,]+: [^\n]*\\(Login Data|logins\.json|key4\.db|Network\\Cookies)\n/ nocase
    condition:
        $a
}

rule Autorun_Inf_Written
{
    meta:
        description = "An autorun.inf file was written"
        technique = "T1091"
    strings:
        $a = /file [a-z,]*write[a-z,]*: [^\n]*\\autorun\.inf\n/ nocase
    condition:
        $a
}

rule Direct_IP_Connections
{
    meta:
        description = "CAPE reported connections to several IP addresses without a name lookup"
    strings:
        $a = "signature: network_multiple_direct_ip\n"
    condition:
        $a
}
