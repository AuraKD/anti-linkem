; Anti-Linkem installer additions (electron-builder NSIS).
; On install: add Anti-Linkem to Windows' list of browsers (per user, no admin needed)
; so it can be picked in Settings > Apps > Default apps straight away.
; The app writes the same entries again on every start, in case they were removed.
; The "Startup" page asks whether to run Anti-Linkem when the user signs in to Windows.
; On uninstall: remove everything again. An update uninstalls the old version first;
; nothing is removed then, or Windows could forget that Anti-Linkem is the default browser.

!define AL_CLIENT "Software\Clients\StartMenuInternet\AntiLinkem"
!define AL_PROGID "Software\Classes\AntiLinkemURL"

; Run on startup. Keep these names and the --startup flag in step with app/windows.js.
; AL_RUN is the list Task Manager shows under "Startup apps"; AL_RUN_APPROVED is
; where Task Manager remembers that the user disabled an entry there.
!define AL_RUN "Software\Microsoft\Windows\CurrentVersion\Run"
!define AL_RUN_APPROVED "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
!define AL_RUN_NAME "Anti-Linkem"

!ifndef BUILD_UNINSTALLER
  Var runOnStartup ; "1" or "0"
  Var runOnStartupCheckbox
!endif

; Start from the current choice, so updating or reinstalling keeps it. This has to
; happen before the old version is uninstalled. A first install starts at "0".
!macro customInit
  StrCpy $runOnStartup "0"
  ReadRegStr $0 HKCU "${AL_RUN}" "${AL_RUN_NAME}"
  ${If} $0 != ""
    StrCpy $runOnStartup "1"
    ; Disabled in Task Manager? The first byte of the saved value is odd if so.
    System::Alloc 16
    Pop $1
    System::Call 'shlwapi::SHGetValueW(p 0x80000001, w "${AL_RUN_APPROVED}", w "${AL_RUN_NAME}", p 0, p r1, *i 16) i .r0'
    ${If} $0 == 0
      System::Call '*$1(&i1 .r2)'
      IntOp $2 $2 & 1
      ${If} $2 == 1
        StrCpy $runOnStartup "0"
      ${EndIf}
    ${EndIf}
    System::Free $1
  ${EndIf}
  ClearErrors
!macroend

; The last page before the files are installed.
!macro customPageAfterChangeDir
  Page custom startupPageCreate startupPageLeave

  Function startupPageCreate
    ${If} ${isUpdated}
      Abort
    ${EndIf}
    !insertmacro MUI_HEADER_TEXT "Startup" "Choose whether Anti-Linkem starts with Windows."
    nsDialogs::Create 1018
    Pop $0
    ${If} $0 == error
      Abort
    ${EndIf}
    ${NSD_CreateCheckbox} 0 0 100% 12u "&Run Anti-Linkem when Windows starts"
    Pop $runOnStartupCheckbox
    ${If} $runOnStartup == "1"
      ${NSD_Check} $runOnStartupCheckbox
    ${EndIf}
    ${NSD_CreateLabel} 12u 16u -12u 36u "It starts quietly in the tray, ready to check links. You can change this later in Anti-Linkem's Settings, or in Task Manager under Startup apps."
    Pop $0
    nsDialogs::Show
  FunctionEnd

  Function startupPageLeave
    ${NSD_GetState} $runOnStartupCheckbox $0
    ${If} $0 == ${BST_CHECKED}
      StrCpy $runOnStartup "1"
    ${Else}
      StrCpy $runOnStartup "0"
    ${EndIf}
  FunctionEnd
!macroend

!macro customInstall
  StrCpy $0 '"$INSTDIR\${APP_EXECUTABLE_FILENAME}"'
  StrCpy $1 '$INSTDIR\${APP_EXECUTABLE_FILENAME},0'
  WriteRegStr HKCU "${AL_CLIENT}" "" "Anti-Linkem"
  WriteRegStr HKCU "${AL_CLIENT}\DefaultIcon" "" "$1"
  WriteRegStr HKCU "${AL_CLIENT}\shell\open\command" "" "$0"
  WriteRegStr HKCU "${AL_CLIENT}\Capabilities" "ApplicationName" "Anti-Linkem"
  WriteRegStr HKCU "${AL_CLIENT}\Capabilities" "ApplicationDescription" "Checks links for IP grabbers and scams before they open."
  WriteRegStr HKCU "${AL_CLIENT}\Capabilities" "ApplicationIcon" "$1"
  WriteRegStr HKCU "${AL_CLIENT}\Capabilities\StartMenu" "StartMenuInternet" "AntiLinkem"
  WriteRegStr HKCU "${AL_CLIENT}\Capabilities\URLAssociations" "http" "AntiLinkemURL"
  WriteRegStr HKCU "${AL_CLIENT}\Capabilities\URLAssociations" "https" "AntiLinkemURL"
  WriteRegStr HKCU "${AL_PROGID}" "" "Anti-Linkem link"
  WriteRegStr HKCU "${AL_PROGID}" "FriendlyTypeName" "Anti-Linkem link"
  WriteRegStr HKCU "${AL_PROGID}\DefaultIcon" "" "$1"
  WriteRegStr HKCU "${AL_PROGID}\shell\open\command" "" '$0 "%1"'
  WriteRegStr HKCU "Software\RegisteredApplications" "Anti-Linkem" "${AL_CLIENT}\Capabilities"

  DeleteRegValue HKCU "${AL_RUN_APPROVED}" "${AL_RUN_NAME}"
  ${If} $runOnStartup == "1"
    WriteRegStr HKCU "${AL_RUN}" "${AL_RUN_NAME}" "$0 --startup"
  ${Else}
    DeleteRegValue HKCU "${AL_RUN}" "${AL_RUN_NAME}"
  ${EndIf}
  ClearErrors
!macroend

!macro customUnInstall
  ${IfNot} ${isUpdated}
    DeleteRegKey HKCU "${AL_CLIENT}"
    DeleteRegKey HKCU "${AL_PROGID}"
    DeleteRegValue HKCU "Software\RegisteredApplications" "Anti-Linkem"
    DeleteRegValue HKCU "${AL_RUN}" "${AL_RUN_NAME}"
    DeleteRegValue HKCU "${AL_RUN_APPROVED}" "${AL_RUN_NAME}"
  ${EndIf}
!macroend
