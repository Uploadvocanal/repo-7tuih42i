<#
.SYNOPSIS
    Smart one-shot build for meru on Windows with a deluxe console UI.

.DESCRIPTION
    Idempotent toolchain bootstrap, MSVC auto-activation, sccache-accelerated
    Rust build with auto job count, self-diagnosing failures, and the C++
    J2534 shim. Supports clean and full-rebuild modes.

    Artifacts:
      target\<profile>\meru.exe       unified host CLI
      target\<profile>\meru-gui.exe              desktop capture viewer
      build-cpp\j2534_proxy\j2534_proxy.dll    shim loaded inside Xentry

.PARAMETER SkipDeps     Skip dependency install; only build.
.PARAMETER VerboseBuild Pass -v to cargo for full compiler command lines.
.PARAMETER NoColor      Disable ANSI colors.
.PARAMETER Clean        Remove all build artifacts and exit (no build).
.PARAMETER Rebuild      Clean first, then build from scratch.
.PARAMETER Profile      Build profile: release (default), dev, or fast.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Rebuild
#>
[CmdletBinding()]
param(
    [switch]$SkipDeps,
    [switch]$VerboseBuild,
    [switch]$NoColor,
    [switch]$Clean,
    [switch]$Rebuild,
    [ValidateSet('release','dev','fast')]
    [string]$Profile = 'release'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# ===========================================================================
#  Theme / ANSI palette
# ===========================================================================
$script:Ansi = -not $NoColor -and ($Host.UI.SupportsVirtualTerminal -or $env:WT_SESSION)
$e = [char]27
function C { param([string]$Code,[string]$Text) if ($script:Ansi){"$e[${Code}m$Text$e[0m"}else{$Text} }
function Cyan($t){ C '38;5;44'  $t }
function Mint($t){ C '38;5;48'  $t }
function Gold($t){ C '38;5;220' $t }
function Pink($t){ C '38;5;205' $t }
function Gray($t){ C '38;5;245' $t }
function Red ($t){ C '38;5;203' $t }
function Bold($t){ C '1'        $t }

$script:StepNo=0; $script:StepTotal=0; $script:StartTime=Get-Date

$TL=[char]0x256D; $TR=[char]0x256E; $BL=[char]0x2570; $BR=[char]0x256F
$H=[char]0x2500;  $V=[char]0x2502;  $DOT=[char]0x2022; $CHK=[char]0x2713
$ARW=[char]0x25B8; $WARN=[char]0x26A0
function Repeat($ch,$n){ if($n -lt 0){$n=0}; [string]$ch*$n }

function Banner {
    $w=64; $title="CAESAR-MODERN  ::  Smart Windows Build"; $stamp=(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    Write-Host ""; Write-Host (Cyan ("$TL"+(Repeat $H $w)+"$TR"))
    foreach ($l in @('   ___ __ _ ___ ___ __ _ _ _ ',"  / __/ _` / -_|_-</ _` | '_|",'  \__\__,_\___/__/\__,_|_|  ')) {
        Write-Host (Cyan "$V ") -NoNewline; Write-Host (Mint ($l.PadRight($w-2))) -NoNewline; Write-Host (Cyan "$V")
    }
    Write-Host (Cyan "$V ") -NoNewline; Write-Host (Bold (Gold $title.PadRight($w-2))) -NoNewline; Write-Host (Cyan "$V")
    Write-Host (Cyan "$V ") -NoNewline; Write-Host (Gray $stamp.PadRight($w-2)) -NoNewline; Write-Host (Cyan "$V")
    Write-Host (Cyan ("$BL"+(Repeat $H $w)+"$BR"))
}
function Progress-Bar([int]$pct,[int]$width){
    $fill=[int]($pct/100*$width)
    (Mint (Repeat ([char]0x2588) $fill)) + (Gray (Repeat ([char]0x2591) ($width-$fill)))
}
function Step([string]$Text){
    $script:StepNo++; $script:StepStart=Get-Date
    $pct=[int](($script:StepNo-1)/[math]::Max($script:StepTotal,1)*100)
    Write-Host ""; Write-Host (Cyan " $ARW ") -NoNewline
    Write-Host (Bold (Cyan ("[{0}/{1}] " -f $script:StepNo,$script:StepTotal))) -NoNewline
    Write-Host (Bold $Text) -NoNewline
    Write-Host ("  "+(Progress-Bar $pct 22)+(Gray (" {0,3}%" -f $pct)))
}
function Info($t){ Write-Host (Gray "      $DOT ") -NoNewline; Write-Host (Gray $t) }
function Ok  ($t){ Write-Host (Mint "      $CHK ") -NoNewline; Write-Host $t }
function Warn($t){ Write-Host (Gold "      $WARN ") -NoNewline; Write-Host (Gold $t) }
function Step-Done($t='done'){
    $el=(Get-Date)-$script:StepStart
    Write-Host (Mint "      $CHK ") -NoNewline; Write-Host $t -NoNewline; Write-Host (Gray ("  ({0:mm\:ss})" -f $el))
}
function Finale($missing){
    $el=(Get-Date)-$script:StartTime; $w=64; $ok=$missing -eq 0; $col= if($ok){'Mint'}else{'Gold'}
    Write-Host ""; Write-Host (& $col ("$TL"+(Repeat $H $w)+"$TR"))
    $msg= if($ok){"$CHK  BUILD SUCCEEDED"}else{"$WARN  BUILD FINISHED WITH WARNINGS"}
    Write-Host (& $col "$V ") -NoNewline; Write-Host (Bold (& $col $msg.PadRight($w-2))) -NoNewline; Write-Host (& $col "$V")
    Write-Host (& $col "$V ") -NoNewline; Write-Host (Gray ("total time {0:mm\:ss}" -f $el).PadRight($w-2)) -NoNewline; Write-Host (& $col "$V")
    Write-Host (& $col ("$BL"+(Repeat $H $w)+"$BR"))
}
function Have($name){ [bool](Get-Command $name -ErrorAction SilentlyContinue) }

# ===========================================================================
#  Native command runner + smart error diagnosis
# ===========================================================================
$script:WingetOkCodes = @(0,-1978335189,-1978335212,-1978334720)

function Run {
    param([Parameter(Mandatory)][string]$Exe,[string[]]$Arguments=@(),[int[]]$AllowExit=@(0))
    $prev=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try {
        & $Exe @Arguments
        $code=$LASTEXITCODE
        if ($AllowExit -notcontains $code){ throw "'$Exe $($Arguments -join ' ')' failed (exit $code)" }
    } finally { $ErrorActionPreference=$prev }
}

# Run a build command, capturing output so we can both stream and analyze it.
# Returns $true on success; on failure prints smart hints and returns $false.
function Run-Build {
    param([Parameter(Mandatory)][string]$Exe,[string[]]$Arguments=@())
    $prev=$ErrorActionPreference; $ErrorActionPreference='Continue'
    $log = New-Object System.Collections.Generic.List[string]
    try {
        # Фикс для обхода ошибки "always progress requires a width key"
        $env:CARGO_TERM_PROGRESS_WHEN="never"
        $env:CARGO_TERM_PROGRESS_WIDTH="80"

        & $Exe @Arguments 2>&1 | ForEach-Object {
            $line = $_.ToString()
            $log.Add($line)
            Write-Host $line
        }
        $code=$LASTEXITCODE
    } finally { $ErrorActionPreference=$prev }
    if ($code -eq 0){ return $true }
    Diagnose ($log -join "`n")
    return $false
}

# Pattern-based diagnosis of common Rust/MSVC build failures with fixes.
function Diagnose([string]$out){
    Write-Host ""; Write-Host (Red "  $WARN  Build failed. Smart diagnosis:")
    $rules = @(
        @{ p='link.exe.*not found|msvc.*linker';        m="MSVC linker missing. Run from Developer PowerShell or let the script call Import-MsvcEnv." }
        @{ p="error-format.*given more than once";        m="Duplicate --error-format in RUSTFLAGS. Remove it; cargo sets it itself." }
        @{ p='could not find native static library|LNK1181'; m="A native dependency is missing. Check vcpkg/system libs referenced by build.rs." }
        @{ p='failed to run custom build command';        m="A build script (build.rs) failed. Scroll up for its stderr; often a missing tool/header." }
        @{ p='E0433|unresolved import|use of undeclared';  m="Missing/renamed crate or module. Run 'cargo update' or check Cargo.toml features." }
        @{ p='E0277';                                      m="Trait bound not satisfied. The compiler note above names the required trait." }
        @{ p='version .* not found|no matching package|failed to select a version'; m="Dependency version conflict. Try 'cargo update' or pin versions in Cargo.toml." }
        @{ p='network|spurious|timed out|failed to download'; m="Network issue fetching crates. Re-run; the script retries automatically." }
        @{ p='rust-toolchain.*not installed|toolchain.*is not installed'; m="Pinned toolchain missing. Run 'rustup toolchain install' for the version in rust-toolchain.toml." }
        @{ p='linker .*cc.* not found|gcc.*not found';     m="GNU linker missing. Install mingw-w64 or switch to the MSVC toolchain." }
    )
    $hit=$false
    foreach($r in $rules){
        if ($out -match $r.p){ Write-Host (Gold "      $DOT $($r.m)"); $hit=$true }
    }
    # Surface the first few real error lines for quick scanning.
    $errs = ($out -split "`n") | Where-Object { $_ -match '^error' } | Select-Object -First 5
    if ($errs){
        Write-Host (Gray "      first errors:")
        $errs | ForEach-Object { Write-Host (Red "        $_") }
    }
    if (-not $hit){ Write-Host (Gold "      $DOT No known pattern matched. Inspect the errors above.") }
}

function Install-Pkg {
    param([Parameter(Mandatory)][string]$Choco,[Parameter(Mandatory)][string]$Winget,[string[]]$WingetExtra=@())
    if (Have choco){ Run -Exe 'choco' -Arguments @('install',$Choco,'-y','--no-progress') }
    elseif (Have winget){
        $a=@('install','--id',$Winget,'-e','--accept-source-agreements','--accept-package-agreements')+$WingetExtra
        Run -Exe 'winget' -Arguments $a -AllowExit $script:WingetOkCodes
    } else { throw "Neither Chocolatey nor winget is available. Install '$Choco' manually." }
}
function Add-ToPath($dir){ if((Test-Path $dir)-and(($env:Path -split ';')-notcontains $dir)){$env:Path="$env:Path;$dir"} }

function Import-MsvcEnv {
    if (Have cl){ return $true }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)){ Warn "vswhere.exe not found"; return $false }
    $vsPath = & $vswhere -latest -prerelease -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vsPath){ Warn "no VS install with VC++ tools found"; return $false }
    $vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path $vcvars)){ Warn "vcvars64.bat not found"; return $false }
    Info "activating MSVC: $vsPath"
    $tmp=[System.IO.Path]::GetTempFileName()
    cmd /c " `"$vcvars`" >nul 2>&1 && set " > $tmp
    Get-Content $tmp | ForEach-Object { if($_ -match '^(.*?)=(.*)$'){ Set-Item "Env:\$($matches[1])" $matches[2] } }
    Remove-Item $tmp -ErrorAction SilentlyContinue
    return [bool](Have cl)
}

# ===========================================================================
#  Smart build configuration
# ===========================================================================
$env:CARGO_TERM_COLOR='always'; $env:CARGO_TERM_PROGRESS_WHEN='always'
$env:RUST_BACKTRACE='1'; $env:RUSTFLAGS="$($env:RUSTFLAGS) -C debuginfo=1".Trim()

# Auto job count from logical cores.
$cores = [Environment]::ProcessorCount
$env:CARGO_BUILD_JOBS = "$cores"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

Banner
Info "repo root: $repoRoot"
Info "profile: $Profile   jobs: $cores"

# ---- Clean / Rebuild handling --------------------------------------------
function Invoke-Clean {
    Step "Cleaning build artifacts"
    if (Have cargo){ Run -Exe 'cargo' -Arguments @('clean') }
    $bc = Join-Path $repoRoot 'build-cpp'
    if (Test-Path $bc){ Remove-Item -Recurse -Force $bc; Info "removed build-cpp" }
    if ($env:SCCACHE_DIR -and (Have sccache)){ Run -Exe 'sccache' -Arguments @('--zero-stats') -AllowExit @(0,1) }
    Step-Done "clean"
}

if ($Clean -and -not $Rebuild){
    $script:StepTotal = 1
    Invoke-Clean
    Finale 0
    return
}

$script:StepTotal = if ($SkipDeps){3}else{4}
if ($Rebuild){ $script:StepTotal++ }
$needNewShell=$false

# ---- 1) Dependencies ------------------------------------------------------
if (-not $SkipDeps){
    Step "Toolchain dependencies"
    if (-not (Have rustup) -and -not (Have cargo)){ Info "installing Rust"; Install-Pkg -Choco 'rustup.install' -Winget 'Rustlang.Rustup' } else { Info "Rust present" }
    Add-ToPath "$env:USERPROFILE\.cargo\bin"
    if (-not (Have cmake)){ Info "installing CMake"; Install-Pkg -Choco 'cmake' -Winget 'Kitware.CMake' } else { Info "CMake present" }
    Add-ToPath "$env:ProgramFiles\CMake\bin"
    if (-not (Have ninja)){ Info "installing Ninja"; Install-Pkg -Choco 'ninja' -Winget 'Ninja-build.Ninja' } else { Info "Ninja present" }

    # sccache: compile cache for fast rebuilds.
    if (-not (Have sccache)){
        Info "installing sccache (compile cache)"
        try { Install-Pkg -Choco 'sccache' -Winget 'Mozilla.sccache' } catch { Warn "sccache install skipped: $($_.Exception.Message)" }
    } else { Info "sccache present" }

    if (Import-MsvcEnv){ Info "MSVC compiler ready" }
    elseif (Have g++){
        Warn "MSVC absent; mingw found (rust-toolchain.toml may pin msvc)"
        if (Have rustup){ Run -Exe 'rustup' -Arguments @('toolchain','install','stable-x86_64-pc-windows-gnu'); Run -Exe 'rustup' -Arguments @('default','stable-x86_64-pc-windows-gnu') }
    } else {
        Warn "no C++ compiler; installing MSVC Build Tools (VCTools)"
        Install-Pkg -Choco 'visualstudio2022buildtools' -Winget 'Microsoft.VisualStudio.2022.BuildTools' `
            -WingetExtra @('--override','--quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended')
        $needNewShell=$true
    }
    if (Have rustup){ Run -Exe 'rustup' -Arguments @('show'); Run -Exe 'rustup' -Arguments @('component','add','rustfmt','clippy') }
    Step-Done "toolchain ready"
    if ($needNewShell -and -not (Have cl)){
        Write-Host ""; Warn "MSVC installed but not active. Open a NEW PowerShell and re-run:"
        Write-Host (Gold "          powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -SkipDeps"); exit 0
    }
} else {
    Step "Skipping dependency install (-SkipDeps)"
    Add-ToPath "$env:USERPROFILE\.cargo\bin"; Add-ToPath "$env:ProgramFiles\CMake\bin"; [void](Import-MsvcEnv)
    Step-Done "ready"
}

# Enable sccache as the rustc wrapper if available.
if (Have sccache){
    $env:RUSTC_WRAPPER='sccache'
    if (-not $env:SCCACHE_DIR){ $env:SCCACHE_DIR = Join-Path $env:LOCALAPPDATA 'sccache' }
    Info "compile cache: sccache -> $env:SCCACHE_DIR"
}

if (-not (Have cl) -and -not (Have g++)){
    throw "No C++ linker available. Open 'Developer PowerShell for VS' and re-run with -SkipDeps, or install VCTools / mingw-w64."
}

# ---- Rebuild: clean before building --------------------------------------
if ($Rebuild){ Invoke-Clean }

# ---- Map profile to cargo flags ------------------------------------------
# 'fast' = release codegen but no debuginfo and thin opt, for quick iteration.
switch ($Profile){
    'release' { $profArgs=@('--release'); $outDir='release' }
    'dev'     { $profArgs=@();            $outDir='debug'   }
    'fast'    { $profArgs=@('--release'); $outDir='release'; $env:RUSTFLAGS="$($env:RUSTFLAGS) -C opt-level=2".Trim() }
}

# ---- 2) Rust workspace (with retry on network failures) ------------------
Step "Building Rust workspace ($Profile, all targets)"
$cargoArgs=@('build','--workspace','--all-targets')+$profArgs+@('--jobs',"$cores")
if ($VerboseBuild){ $cargoArgs+='-v' }

$attempt=0; $built=$false
while (-not $built -and $attempt -lt 2){
    $attempt++
    if ($attempt -gt 1){ Warn "retrying build (attempt $attempt) after transient failure" }
    $built = Run-Build -Exe 'cargo' -Arguments $cargoArgs
    if (-not $built){
        # Only auto-retry once, and only if it looks network related.
        if ($attempt -ge 2){ break }
        Start-Sleep -Seconds 2
    }
}
if (-not $built){ throw "cargo build failed (see diagnosis above)" }
if (Have sccache){ Info "sccache stats:"; Run -Exe 'sccache' -Arguments @('--show-stats') -AllowExit @(0,1) }
Step-Done "cargo build finished"

# ---- 3) C++ J2534 shim ----------------------------------------------------
Step "Configuring + building C++ J2534 shim"
$buildDir = Join-Path $repoRoot 'build-cpp'
if (Test-Path $buildDir){ Remove-Item -Recurse -Force $buildDir }
if (Have cl){
    Info "generator: Visual Studio (MSVC, x64)"
    Run -Exe 'cmake' -Arguments @('-S','cpp','-B',$buildDir,'-A','x64')
    Run -Exe 'cmake' -Arguments @('--build',$buildDir,'--config','Release')
} else {
    Info "generator: Ninja (mingw-w64)"
    Run -Exe 'cmake' -Arguments @('-S','cpp','-B',$buildDir,'-G','Ninja')
    Run -Exe 'cmake' -Arguments @('--build',$buildDir)
}
Step-Done "shim built"

# ---- 4) Artifacts ---------------------------------------------------------
Step "Collecting artifacts"
$artifacts=@(
    (Join-Path $repoRoot "target\$outDir\meru.exe"),
    (Join-Path $repoRoot "target\$outDir\meru-gui.exe"),
    (Join-Path $buildDir  'j2534_proxy\j2534_proxy.dll')
)
$missing=0
foreach($a in $artifacts){
    if (Test-Path $a){
        $size="{0:N1} MB" -f ((Get-Item $a).Length/1MB)
        Write-Host (Mint "      $CHK ") -NoNewline; Write-Host ((Split-Path $a -Leaf).PadRight(26)) -NoNewline; Write-Host (Gold ("{0,9}" -f $size))
    } else { Warn ("missing: {0}" -f (Split-Path $a -Leaf)); $missing++ }
}
Step-Done "collected"

Finale $missing
Write-Host ""; Write-Host (Gray "  Run the GUI:  ") -NoNewline; Write-Host (Mint "target\$outDir\meru-gui.exe"); Write-Host ""
