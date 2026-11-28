' ==============================================================================
' ULTINETMON PRO - WINDOWS HEADLESS SERVICE STOPPER
' ==============================================================================
Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

strCurrentDir = fso.GetParentFolderName(WScript.ScriptFullName)
strBatPath = strCurrentDir & "\Stop_Vedetta.bat"

WshShell.Run """" & strBatPath & """", 0, True
