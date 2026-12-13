; Remove Anti-Linkem's "browser" registry entries when the app is uninstalled.
!macro customUnInstall
  DeleteRegKey HKCU "Software\Clients\StartMenuInternet\AntiLinkem"
  DeleteRegKey HKCU "Software\Classes\AntiLinkemURL"
  DeleteRegValue HKCU "Software\RegisteredApplications" "Anti-Linkem"
!macroend
