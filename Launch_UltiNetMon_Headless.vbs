' ==============================================================================
' ULTINETMON PRO - WINDOWS HEADLESS VBSCRIPT LAUNCHER (NO TERMINAL WINDOW)
' ==============================================================================
Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

' Dynamic current directory detection
strCurrentDir = fso.GetParentFolderName(WScript.ScriptFullName)
strBatPath = strCurrentDir & "\ultinetmon_launcher.bat"

' Run with window style 0 (completely hidden) and false (non-blocking)
WshShell.Run """" & strBatPath & """", 0, False
