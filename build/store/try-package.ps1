# Installs the Store package on this (throwaway) Windows machine and checks what a
# Store app does differently. Used by .github/workflows/store.yml. The Store signs
# the real package; here a copy is signed with a certificate made on the spot, so
# don't run this on your own PC: it makes Windows trust that certificate.
$ErrorActionPreference = 'Stop'
$failed = 0
function Check($name, $ok, $detail) {
  if ($ok) { Write-Host "ok    $name" } else { Write-Host "FAIL  $name  $detail"; $script:failed++ }
}
function WaitFor([scriptblock]$test, $seconds = 40) {
  for ($i = 0; $i -lt $seconds * 2; $i++) { $r = & $test; if ($r) { return $r }; Start-Sleep -Milliseconds 500 }
}

$appx = (Get-Content package.json -Raw -Encoding UTF8 | ConvertFrom-Json).build.appx
$work = Join-Path $env:TEMP 'al-store'
New-Item $work -ItemType Directory -Force | Out-Null

# ---- sign a copy and install it ----
$package = Join-Path $work 'test.appx'
Copy-Item (Get-Item dist\*.appx).FullName $package
$cert = New-SelfSignedCertificate -Type Custom -Subject $appx.publisher -KeyUsage DigitalSignature -CertStoreLocation Cert:\CurrentUser\My -TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}'
Export-Certificate -Cert $cert -FilePath "$work\test.cer" | Out-Null
Import-Certificate -FilePath "$work\test.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' | Sort-Object FullName | Select-Object -Last 1
& $signtool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint $package
if ($LASTEXITCODE) { throw 'signing failed' }
Add-AppxPackage $package
$installed = Get-AppxPackage $appx.identityName
Check 'installs' $installed
# The Store refuses versions that start with 0 or don't end with 0.
Check 'has a version the Store accepts' ($installed.Version -match '^[1-9]\d*\.\d+\.\d+\.0$') "got: $($installed.Version)"
$family = $installed.PackageFamilyName
$appId = "$family!$($appx.applicationId)"

# ---- a stand-in browser that writes down how it was started ----
Add-Type -OutputAssembly "$work\browser.exe" -OutputType ConsoleApplication -TypeDefinition @'
using System; using System.IO; using System.Text; using System.Runtime.InteropServices;
class P {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern int GetCurrentPackageFullName(ref int length, StringBuilder name);
  static void Main(string[] args) {
    int n = 0;
    bool inside = GetCurrentPackageFullName(ref n, null) != 15700; // APPMODEL_ERROR_NO_PACKAGE
    string data = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    File.WriteAllText(Path.Combine(data, "al-browser-was-here.txt"), "x");
    string dir = AppDomain.CurrentDomain.BaseDirectory;
    File.WriteAllText(Path.Combine(dir, "opened.txt"), string.Join(" ", args) + "|inside=" + inside);
  }
}
'@
$data = Join-Path $env:APPDATA 'Anti-Linkem'
New-Item $data -ItemType Directory -Force | Out-Null
$settings = @{ browser = @{ name = 'Test'; path = "$work\browser.exe" }; allowed = @('example.com') } | ConvertTo-Json
[IO.File]::WriteAllText("$data\settings.json", $settings)

# ---- a clicked link: Windows starts the app with it, the app hands it to the browser ----
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[void][Windows.System.Launcher, Windows.System, ContentType = WindowsRuntime]
$options = New-Object Windows.System.LauncherOptions
$options.TargetApplicationPackageFamilyName = $family
$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
$link = 'https://example.com/a?b=1&c=2'
$launch = $asTask.MakeGenericMethod([bool]).Invoke($null, @([Windows.System.Launcher]::LaunchUriAsync([Uri]$link, $options)))
Check 'Windows gives it web links' ($launch.Wait(30000) -and $launch.Result) 'LaunchUriAsync said no'
$opened = WaitFor { if (Test-Path "$work\opened.txt") { Get-Content "$work\opened.txt" -Raw } }
Check 'a safe link reaches the browser unchanged' ($opened -like "$link|*") "got: $opened"
# Inside the package, a browser would save its own files in Anti-Linkem's private folder.
Check 'the browser runs outside the Store package' ($opened -like '*inside=False*') "got: $opened"
Check 'the browser saves its files in the normal place' (Test-Path "$env:APPDATA\al-browser-was-here.txt") 'redirected into the package'

# ---- the browser extension ----
$copy = Join-Path $env:USERPROFILE 'Anti-Linkem extension\manifest.json'
Check 'the extension is copied to the user folder' (WaitFor { Test-Path $copy } 10) $copy
$answer = curl.exe -s -X POST -H 'Origin: chrome-extension://dkhkiipgdbpbdlofdngbfjgdcmoiljmo' http://127.0.0.1:47615/hello
Check 'the extension can reach the app' ($answer -like '*"status":"ok"*') "got: $answer"

# ---- registration ----
$capabilities = (Get-ItemProperty HKCU:\Software\RegisteredApplications).PSObject.Properties | Where-Object { $_.Value -like "*$family*" -or $_.Value -like "*$($appx.identityName)*" }
Check 'listed under Default apps' $capabilities
if ($capabilities) {
  $associations = Get-ItemProperty "HKCU:\$($capabilities.Value)\URLAssociations"
  Check 'for http and https' ($associations.http -and $associations.https)
}
Check 'leaves the normal installer''s entries alone' (-not (Test-Path HKCU:\Software\Clients\StartMenuInternet\AntiLinkem))
$startup = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$family\AntiLinkemStartup"
$state = (Get-ItemProperty $startup -ErrorAction SilentlyContinue).State
Check 'run on startup is there, and off' ($state -eq 0) "state: $state"

$log = Get-ChildItem "$data\anti-linkem.log", "$env:LOCALAPPDATA\Packages\$family\LocalCache\Roaming\Anti-Linkem\anti-linkem.log" -ErrorAction SilentlyContinue
Write-Host "--- app log"; $log | ForEach-Object { Write-Host $_.FullName; Get-Content $_.FullName | Write-Host }

# ---- uninstall ----
Get-Process Anti-Linkem -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-AppxPackage $installed.PackageFullName
Check 'uninstalls' (-not (Get-AppxPackage $appx.identityName))
if ($failed) { throw "$failed checks failed" }
