param(
  [ValidateSet('x64','x86','both')]
  [string]$Arch = 'both',
  [ValidateSet('Release','Debug')]
  [string]$Config = 'Release',
  [switch]$RunTests = $true
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) { throw "Visual Studio with C++ x86/x64 tools not found." }

function Build-Arch([string]$targetArch) {
  Write-Host "=== Building KinHook ($targetArch, $Config) ===" -ForegroundColor Cyan
  $vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvarsall.bat"
  $vcvarsArg = if ($targetArch -eq 'x64') { 'amd64' } else { 'x86' }
  $outDir = Join-Path $root "build\$targetArch-$Config"
  $objDir = Join-Path $outDir "obj"
  New-Item -ItemType Directory -Force -Path $objDir | Out-Null

  $optFlags = if ($Config -eq 'Release') { '/O2 /DNDEBUG /MT' } else { '/Od /Zi /MTd' }
  $incFlags = "/I`"$root\include`" /I`"$root\third_party\zydis\amalgamated-dist`""
  $zydisC = Join-Path $root 'third_party\zydis\amalgamated-dist\Zydis.c'
  $zydisObj = Join-Path $objDir 'Zydis.obj'

  $srcs = @(
    'src\core\memory.cpp',
    'src\core\target.cpp',
    'src\core\provenance.cpp',
    'src\lifecycle\rundown.cpp',
    'src\hooks\receipt.cpp',
    'src\hooks\iat_hook.cpp',
    'src\hooks\vtable_hook.cpp',
    'src\hooks\hook_engine.cpp',
    'src\hooks\mid_hook.cpp',
    'src\hooks\hook_group.cpp',
    'src\intervention\cursor_lease.cpp',
    'src\intervention\input_lease.cpp'
  )

  $cmdLines = @()
  $cmdLines += "@echo off"
  $cmdLines += "set `"PATH=$(Split-Path -Parent $vswhere);%SystemRoot%\System32;%SystemRoot%;%SystemRoot%\System32\Wbem`""
  $cmdLines += "call `"$vcvars`" $vcvarsArg >nul || exit /b 1"

  # Compile Zydis once (cached if already built)
  if (-not (Test-Path $zydisObj)) {
    $cmdLines += "cl /nologo /c /TC /DZYDIS_STATIC_BUILD /DZYCORE_STATIC_BUILD $optFlags /W0 $incFlags `"$zydisC`" /Fo`"$zydisObj`" || exit /b 1"
  }

  $objs = @("`"$zydisObj`"")
  foreach ($s in $srcs) {
    $full = Join-Path $root $s
    $base = [System.IO.Path]::GetFileNameWithoutExtension($s)
    $obj = Join-Path $objDir "$base.obj"
    $objs += "`"$obj`""
    $cmdLines += "cl /nologo /c /std:c++17 /EHsc /W4 /wd4100 /DZYDIS_STATIC_BUILD /DZYCORE_STATIC_BUILD $optFlags $incFlags `"$full`" /Fo`"$obj`" || exit /b 1"
  }

  $libPath = Join-Path $outDir "kinhook.lib"
  $cmdLines += "lib /nologo /OUT:`"$libPath`" $($objs -join ' ') || exit /b 1"

  # Build tests
  $tests = @('test_handoff_lease', 'test_hooks_native', 'test_interventions')
  foreach ($t in $tests) {
    $tSrc = Join-Path $root "tests\$t.cpp"
    $tExe = Join-Path $outDir "$t.exe"
    $cmdLines += "cl /nologo /std:c++17 /EHsc /W4 /wd4100 $optFlags $incFlags `"$tSrc`" `"$libPath`" psapi.lib user32.lib /Fe:`"$tExe`" /Fo`"$objDir\$t.obj`" || exit /b 1"
  }

  $bat = Join-Path $outDir "build.cmd"
  # The folder's path is in the file, and it may hold letters beyond ASCII. cmd.exe reads the file in
  # the console's code page, so such a file starts by switching to UTF-8, and the page is put back after.
  $page = $null
  if (($cmdLines -join '') -match '[^\x00-\x7F]') {
    $cmdLines = @('@chcp 65001 >nul') + $cmdLines
    $page = "$(& cmd.exe /d /c 'chcp')" -replace '\D', ''
  }
  [IO.File]::WriteAllText($bat, ($cmdLines -join "`r`n") + "`r`n", (New-Object Text.UTF8Encoding $false))
  & cmd.exe /c "`"$bat`""
  $code = $LASTEXITCODE
  if ($page) { & cmd.exe /d /c "chcp $page >nul" }
  if ($code -ne 0) { throw "KinHook build failed for $targetArch ($code)" }

  if ($RunTests) {
    foreach ($t in $tests) {
      $tExe = Join-Path $outDir "$t.exe"
      Write-Host "Running $targetArch/$t..." -ForegroundColor Yellow
      & $tExe
      if ($LASTEXITCODE -ne 0) { throw "Test failed: $targetArch/$t" }
    }
  }
}

if ($Arch -eq 'both' -or $Arch -eq 'x64') { Build-Arch 'x64' }
if ($Arch -eq 'both' -or $Arch -eq 'x86') { Build-Arch 'x86' }
if ($RunTests) { Write-Host "=== KinHook build & tests PASSED ===" -ForegroundColor Green }
else { Write-Host "=== KinHook build PASSED (tests skipped) ===" -ForegroundColor Green }
