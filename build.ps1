New-Item -ItemType Directory -Path plugins\osquery -Force
New-Item -ItemType Directory -Path plugins\dosai -Force
New-Item -ItemType Directory -Path plugins\trivy -Force
New-Item -ItemType Directory -Path plugins\trustinspector -Force
New-Item -ItemType Directory -Path plugins\golem -Force

$upxVersion = "5.3.1"
$upxArchive = "upx-$upxVersion-win64.zip"
$upxArchiveSha256 = "9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04"
$osqueryVersion = "5.24.1"
$osqueryArchive = "osquery-$osqueryVersion.windows_x86_64.zip"
$osqueryArchiveSha256 = "a71d6d3f57b9fb051988c341fd5186c548fcf83bc94f73cc2cc0a83d702391e9"
$dosaiVersion = "5.1.0"
$dosaiArchive = "Dosai.exe"
$dosaiArchiveSha256 = "493cb837842b3412c2e8b1a2b4d7685061517fe045c1efc2a3e4aede0fb425b1"
# The version the Go tools stamp via -X main.version; the Makefiles read the
# same file, so a Windows binary and a Make-built binary of one commit always
# agree.
$pluginVersion = (Get-Content package.json -Raw | ConvertFrom-Json).version

function Assert-Sha256 {
  param(
	[Parameter(Mandatory = $true)][string]$Path,
	[Parameter(Mandatory = $true)][string]$ExpectedHash
  )

  $actualHash = (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualHash -ne $ExpectedHash.ToLowerInvariant()) {
	Remove-Item $Path -Force -ErrorAction SilentlyContinue
	throw "SHA-256 mismatch for $Path. Expected $ExpectedHash but got $actualHash"
  }
}

# Runs a script block until it succeeds, for the steps that need the network.
function Invoke-WithRetry {
  param(
	[Parameter(Mandatory = $true)][string]$Name,
	[Parameter(Mandatory = $true)][scriptblock]$Action,
	[int]$Attempts = 5
  )

  for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
	try {
	  $global:LASTEXITCODE = 0
	  & $Action
	  if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
	  return
	} catch {
	  if ($attempt -eq $Attempts) { throw "$Name failed after $Attempts attempts: $_" }
	  $delay = 10 * [math]::Pow(2, $attempt - 1)
	  Write-Host "$Name failed (attempt $attempt of $Attempts), trying again in ${delay}s: $_"
	  Start-Sleep -Seconds $delay
	}
  }
}

# A damaged transfer shows up as a wrong hash, so that is retried as well.
function Get-VerifiedFile {
  param(
	[Parameter(Mandatory = $true)][string]$Uri,
	[Parameter(Mandatory = $true)][string]$Path,
	[Parameter(Mandatory = $true)][string]$ExpectedHash
  )

  Invoke-WithRetry -Name "Download of $Uri" -Action {
	Invoke-WebRequest -Uri $Uri -UseBasicParsing -OutFile $Path -TimeoutSec 600 -ErrorAction Stop
	Assert-Sha256 -Path $Path -ExpectedHash $ExpectedHash
  }
}

# PowerShell carries on after a native command that failed.
function Assert-NativeSuccess {
  param([Parameter(Mandatory = $true)][string]$Name)
  if ($LASTEXITCODE -ne 0) { throw "$Name failed with exit code $LASTEXITCODE" }
}

Get-VerifiedFile -Uri "https://github.com/upx/upx/releases/download/v$upxVersion/$upxArchive" -Path $upxArchive -ExpectedHash $upxArchiveSha256
Expand-Archive -Path $upxArchive -DestinationPath . -Force

Get-VerifiedFile -Uri "https://github.com/osquery/osquery/releases/download/$osqueryVersion/$osqueryArchive" -Path $osqueryArchive -ExpectedHash $osqueryArchiveSha256
Expand-Archive -Path $osqueryArchive -DestinationPath . -Force
copy "osquery-$osqueryVersion.windows_x86_64\Program Files\osquery\osqueryi.exe" plugins\osquery\osqueryi-windows-amd64.exe
# osqueryi.exe is built with Control Flow Guard since osquery 5.24.1. UPX
# refuses such files, and --force would strip the guard, so it ships unpacked.
plugins\osquery\osqueryi-windows-amd64.exe --help

Get-VerifiedFile -Uri "https://github.com/owasp-dep-scan/dosai/releases/download/v$dosaiVersion/$dosaiArchive" -Path plugins/dosai/dosai-windows-amd64.exe -ExpectedHash $dosaiArchiveSha256

cd thirdparty\trivy
# Mirror the Makefile's GOPIN: trivy v0.74.0 targets encoding/json/v2 as Go
# 1.26 exposed it under GOEXPERIMENT=jsonv2. Go 1.27 stabilised the package
# with a changed API (json.SkipFunc is gone), so pin the toolchain here too.
$env:GOTOOLCHAIN = "go1.26.12"
$env:GOEXPERIMENT = "jsonv2"
$env:CGO_ENABLED = "0"
# Mirror the Makefile's slim build: vendor the dependencies, apply
# overlay/patches to the vendored Trivy and build through the overlay. A patch
# that no longer applies must stop the build, not fall back to a full one.
Invoke-WithRetry -Name "go mod vendor for trivy-cdxgen" -Action { go mod vendor }
go run ./overlay
if ($LASTEXITCODE -ne 0) { throw "overlay/patches no longer apply to the vendored Trivy" }
# Mirror the Makefile's trivy_version: the Trivy release from go.mod, with a
# -cdx suffix because this is the patched wrapper, not Trivy itself.
$trivyRequire = Select-String -Path go.mod -Pattern '^\s*github\.com/aquasecurity/trivy v(\S+)' | Select-Object -First 1
if (-not $trivyRequire) { throw "go.mod does not require github.com/aquasecurity/trivy" }
$trivyVersion = $trivyRequire.Matches[0].Groups[1].Value + "-cdx"
# Quoted: PowerShell splits an unquoted native argument at "=." and would
# pass ".overlay/overlay.json" to go as a package path.
go build -mod=vendor "-overlay=.overlay/overlay.json" -trimpath -buildvcs=false -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=$trivyVersion -extldflags=-Wl,-z,now,-z,relro" -o build\trivy-windows-amd64.exe
if ($LASTEXITCODE -ne 0) { throw "go build failed for trivy-cdxgen" }
& "..\..\upx-$upxVersion-win64\upx.exe" -9 --lzma build\trivy-windows-amd64.exe
copy build\* ..\..\plugins\trivy\
Remove-Item build -Recurse -Force
cd ..\..

# golem and trustinspector require Go 1.27; drop the trivy-only pins.
Remove-Item Env:GOTOOLCHAIN -ErrorAction SilentlyContinue
Remove-Item Env:GOEXPERIMENT -ErrorAction SilentlyContinue


cd thirdparty\golem
$env:CGO_ENABLED = "0"
# go-test.yml runs the test suite.
Invoke-WithRetry -Name "go mod download for golem" -Action { go mod download }
go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$pluginVersion -extldflags=-Wl,-z,now,-z,relro" -o build\golem-windows-amd64.exe .\cmd\golem
Assert-NativeSuccess "go build for golem"
& "..\..\upx-$upxVersion-win64\upx.exe" -9 --lzma build\golem-windows-amd64.exe
copy build\* ..\..\plugins\golem\
Remove-Item build -Recurse -Force
cd ..\..

cd thirdparty\trustinspector
$env:CGO_ENABLED = "0"
Invoke-WithRetry -Name "go mod download for trustinspector" -Action { go mod download }
go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$pluginVersion -extldflags=-Wl,-z,now,-z,relro" -o build\trustinspector-cdxgen-windows-amd64.exe
Assert-NativeSuccess "go build for trustinspector"
& "..\..\upx-$upxVersion-win64\upx.exe" -9 --lzma build\trustinspector-cdxgen-windows-amd64.exe
copy build\* ..\..\plugins\trustinspector\
Remove-Item build -Recurse -Force
cd ..\..

New-Item -ItemType Directory -Path plugins\rusi -Force
cd thirdparty\rusi
Invoke-WithRetry -Name "cargo fetch for rusi" -Action { cargo fetch --locked }
cargo build -p rusi-cli --release --locked
Assert-NativeSuccess "cargo build for rusi"
copy target\release\rusi.exe ..\..\plugins\rusi\rusi-windows-amd64.exe
& "..\..\upx-$upxVersion-win64\upx.exe" -9 --lzma ..\..\plugins\rusi\rusi-windows-amd64.exe
cd ..\..

New-Item -ItemType Directory -Path plugins\cdxui -Force
cd thirdparty\cdxui
Invoke-WithRetry -Name "cargo fetch for cdxui" -Action { cargo fetch --locked }
cargo build --release --locked
Assert-NativeSuccess "cargo build for cdxui"
copy target\release\cdxui.exe ..\..\plugins\cdxui\cdxui-windows-amd64.exe
& "..\..\upx-$upxVersion-win64\upx.exe" -9 --lzma ..\..\plugins\cdxui\cdxui-windows-amd64.exe
cd ..\..

# kosi is NOT built here on purpose: Windows is a declared kosi exemption
# (scripts/plugin-platform-support.sh) until a Windows runner job wires the
# MSVC-toolchain native-image build; the kosi-portable.jar fallback covers
# Windows consumers in the meantime.
New-Item -ItemType Directory -Path plugins\cdxrs -Force
cd thirdparty\cdxrs
Invoke-WithRetry -Name "cargo fetch for cdxrs" -Action { cargo fetch --locked }
cargo build --release --locked
Assert-NativeSuccess "cargo build for cdxrs"
copy target\release\cdxrs.exe ..\..\plugins\cdxrs\cdxrs-windows-amd64.exe
& "..\..\upx-$upxVersion-win64\upx.exe" -9 --lzma ..\..\plugins\cdxrs\cdxrs-windows-amd64.exe
cd ..\..

New-Item -ItemType Directory -Path plugins\romi -Force
cd thirdparty\romi
Invoke-WithRetry -Name "cargo fetch for romi" -Action { cargo fetch --locked }
cargo build --release --locked
Assert-NativeSuccess "cargo build for romi"
copy target\release\romi.exe ..\..\plugins\romi\romi-windows-amd64.exe
& "..\..\upx-$upxVersion-win64\upx.exe" -9 --lzma ..\..\plugins\romi\romi-windows-amd64.exe
cd ..\..

node .\scripts\generate-metadata.js .\plugins

Remove-Item "osquery-$osqueryVersion.windows_x86_64" -Recurse -Force
Remove-Item $osqueryArchive -Recurse -Force
Remove-Item "upx-$upxVersion-win64" -Recurse -Force
Remove-Item $upxArchive -Recurse -Force
