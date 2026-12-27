# Installs a signed test build and checks it on a throwaway Windows machine.
# Used by .github/workflows/check-installer.yml.
$ErrorActionPreference = 'Stop'
$failed = 0
function Check($name, $ok, $detail) {
  if ($ok) { Write-Host "ok    $name" } else { Write-Host "FAIL  $name  $detail"; $script:failed++ }
}
function WaitFor([scriptblock]$test, $seconds = 40) {
  for ($i = 0; $i -lt $seconds * 2; $i++) { $r = & $test; if ($r) { return $r }; Start-Sleep -Milliseconds 500 }
}
function Signed($file) { (Get-AuthenticodeSignature -LiteralPath $file).Status -eq 'Valid' }

$setup = (Get-Item dist\Anti-Linkem-Setup-*.exe).FullName
Check 'the installer is signed' (Signed $setup)

# Updates are refused if the installer doesn't match latest.yml, so it must describe the signed file.
$sha = [Security.Cryptography.SHA512]::Create()
$stream = [IO.File]::OpenRead($setup)
$hash = [Convert]::ToBase64String($sha.ComputeHash($stream)); $stream.Close()
Check 'latest.yml describes the signed installer' ((Get-Content dist\latest.yml -Raw).Contains($hash))

Start-Process $setup -ArgumentList '/S' -Wait
$folder = "$env:LOCALAPPDATA\Programs\anti-linkem"
$app = "$folder\Anti-Linkem.exe"
Check 'installs' (Test-Path $app) $folder
Check 'the app is signed' (Signed $app)
Check 'the uninstaller is signed' (Signed "$folder\Uninstall Anti-Linkem.exe")
Check 'updates must come from the same publisher' ((Get-Content "$folder\resources\app-update.yml" -Raw) -like '*Anti-Linkem Test*')
Write-Host '--- program files that are not signed (they come with Electron):'
Get-ChildItem $folder -Recurse -Include *.exe, *.dll, *.node | Where-Object { -not (Signed $_.FullName) } | ForEach-Object { Write-Host "      $($_.Name)" }

$capabilities = Get-ItemProperty 'HKCU:\Software\Clients\StartMenuInternet\AntiLinkem\Capabilities\URLAssociations' -ErrorAction SilentlyContinue
Check 'listed as a browser for http and https' ($capabilities.http -and $capabilities.https)

# A clicked link, handed to a stand-in browser that writes down what it was given.
$work = Join-Path $env:TEMP 'al-check'
New-Item $work, "$env:APPDATA\Anti-Linkem" -ItemType Directory -Force | Out-Null
Add-Type -OutputAssembly "$work\browser.exe" -OutputType ConsoleApplication -TypeDefinition 'class P { static void Main(string[] a) { System.IO.File.WriteAllText(System.IO.Path.Combine(System.AppDomain.CurrentDomain.BaseDirectory, "opened.txt"), string.Join(" ", a)); } }'
$settings = @{ browser = @{ name = 'Test'; path = "$work\browser.exe" }; allowed = @('example.com') } | ConvertTo-Json
[IO.File]::WriteAllText("$env:APPDATA\Anti-Linkem\settings.json", $settings)
$link = 'https://example.com/a?b=1&c=2'
Start-Process $app -ArgumentList "`"$link`""
$opened = WaitFor { if (Test-Path "$work\opened.txt") { Get-Content "$work\opened.txt" -Raw } }
Check 'a safe link reaches the browser unchanged' ($opened -eq $link) "got: $opened"
$answer = curl.exe -s -X POST -H 'Origin: chrome-extension://dkhkiipgdbpbdlofdngbfjgdcmoiljmo' http://127.0.0.1:47615/hello
Check 'the browser extension can reach the app' ($answer -like '*"status":"ok"*') "got: $answer"

Get-Process Anti-Linkem -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Process "$folder\Uninstall Anti-Linkem.exe" -ArgumentList '/S' -Wait
Check 'uninstalls' (WaitFor { -not (Test-Path $app) })
Check 'leaves Windows'' list of browsers' (WaitFor { -not (Test-Path 'HKCU:\Software\Clients\StartMenuInternet\AntiLinkem') })
if ($failed) { throw "$failed checks failed" }
