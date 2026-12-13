; Anti-Linkem installer additions (electron-builder NSIS).
; On install: add Anti-Linkem to Windows' list of browsers (per user, no admin needed)
; so it can be picked in Settings > Apps > Default apps straight away.
; The app writes the same entries again on every start, in case they were removed.
; On uninstall: remove them again.

!define AL_CLIENT "Software\Clients\StartMenuInternet\AntiLinkem"
!define AL_PROGID "Software\Classes\AntiLinkemURL"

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
!macroend

!macro customUnInstall
  DeleteRegKey HKCU "${AL_CLIENT}"
  DeleteRegKey HKCU "${AL_PROGID}"
  DeleteRegValue HKCU "Software\RegisteredApplications" "Anti-Linkem"
!macroend
