# One-time setup of the Windows test host (docs/m5-plan.md, W0).
#
# Run as the VM's local administrator, in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File setup.ps1
#
# Windows Server 2022 has no winget, so this downloads pinned installers,
# checks each one's SHA-256 and Authenticode signature, and installs them
# silently.
#
# - Git and CMake: hashes match what those projects publish; signed.
# - rustup-init 1.29.3: the hash rustup publishes beside it; unsigned.
# - Python: hash from an HTTPS download (2026-12-10); signed.
# - Strawberry Perl and NASM: hash from an HTTPS download (2026-12-10),
#   matched again by the VM's own download from another network; both
#   unsigned, so the hash is the only check.
# - VS Build Tools bootstrapper: changes with every release; signature only.
#
# Safe to rerun: an installed tool is skipped. Takes about 20 minutes, most
# of it the VS Build Tools. Ends by printing the versions and the TPM state.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this from an elevated (administrator) PowerShell'
}

# The TPM first: without a ready TPM 2.0 nothing else is worth installing.
$tpm = Get-Tpm
$spec = (Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm).SpecVersion
if (-not ($tpm.TpmPresent -and $tpm.TpmReady -and $spec -like '2.0*')) {
    throw "no ready TPM 2.0 (present=$($tpm.TpmPresent) ready=$($tpm.TpmReady) spec=$spec)"
}

$dl = Join-Path $env:TEMP 'ov-setup'
New-Item -ItemType Directory -Force -Path $dl | Out-Null

function Get-Installer([string]$url, [string]$sha256, [switch]$Unsigned) {
    $file = Join-Path $dl ($url.Split('/')[-1])
    if ($file -notmatch '\.(exe|msi)$') { $file += '.exe' }
    if (-not (Test-Path $file)) {
        Write-Host "download $url"
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $file
    }
    if ($sha256) {
        $got = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant()
        if ($got -ne $sha256) {
            Remove-Item $file
            throw "$file : SHA-256 $got, expected $sha256"
        }
    }
    $sig = Get-AuthenticodeSignature $file
    if ($Unsigned -and $sha256 -and $sig.Status -eq 'NotSigned') {
        # Allowed only with a pinned hash: the hash is the whole check.
        Write-Host "ok $([IO.Path]::GetFileName($file)) unsigned, SHA-256 pinned"
        return $file
    }
    if ($sig.Status -ne 'Valid') {
        throw "$file : signature $($sig.Status)"
    }
    Write-Host "ok $([IO.Path]::GetFileName($file)) signed by $($sig.SignerCertificate.Subject)"
    return $file
}

function Invoke-Installer([string]$file, [string[]]$installerArgs) {
    if ($file -like '*.msi') {
        $p = Start-Process msiexec.exe -ArgumentList (@('/i', "`"$file`"", '/qn', '/norestart') + $installerArgs) -Wait -PassThru
    } else {
        $p = Start-Process $file -ArgumentList $installerArgs -Wait -PassThru
    }
    # 3010: success, reboot wanted later.
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
        throw "$file exited $($p.ExitCode)"
    }
}

function Have([string]$cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }

function Update-Path {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' +
                [Environment]::GetEnvironmentVariable('Path', 'User')
}

if (-not (Have git)) {
    $f = Get-Installer 'https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.1/Git-2.47.1-64-bit.exe' `
                       '25527923debc06515b3016f2d6bca0820656e8281a23be2f43bfb658bd5dda70'
    Invoke-Installer $f @('/VERYSILENT', '/NORESTART', '/NOCANCEL', '/SP-')
}
if (-not (Have python)) {
    $f = Get-Installer 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe' `
                       '71bd44e6b0e91c17558963557e4cdb80b483de9b0a0a9717f06cf896f95ab598'
    Invoke-Installer $f @('/quiet', 'InstallAllUsers=1', 'PrependPath=1', 'Include_test=0')
}
if (-not (Test-Path 'C:\Strawberry\perl\bin\perl.exe')) {
    $f = Get-Installer 'https://github.com/StrawberryPerl/Perl-Dist-Strawberry/releases/download/SP_54001_64bit_UCRT/strawberry-perl-5.40.0.1-64bit.msi' `
                       '29f72c3403d316b5ec48204546a7aad6b5567ff9a346cacd94af81fe0ffdc83e' -Unsigned
    Invoke-Installer $f @()
}
if (-not (Have cmake)) {
    $f = Get-Installer 'https://github.com/Kitware/CMake/releases/download/v3.31.2/cmake-3.31.2-windows-x86_64.msi' `
                       '9d0c8ecad08cd6fe167328da26d4830335d8e5f5879e8d4b7cf635b4d1907262'
    Invoke-Installer $f @('ADD_CMAKE_TO_PATH=System')
}
$nasmDir = 'C:\Program Files\NASM'
if (-not (Test-Path "$nasmDir\nasm.exe")) {
    $f = Get-Installer 'https://www.nasm.us/pub/nasm/releasebuilds/2.16.03/win64/nasm-2.16.03-installer-x64.exe' `
                       '657e1252676cfb26a008835c20a760f731c8e0414469a4ed0f83f0fb059cdd35' -Unsigned
    Invoke-Installer $f @('/S')
}
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($machinePath -notlike "*$nasmDir*") {
    [Environment]::SetEnvironmentVariable('Path', "$machinePath;$nasmDir", 'Machine')
}

# MSVC C/C++ build tools: the msvc target (for CFG, docs/m5-service.md)
# and aws-lc. --wait blocks until the installer really finishes.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$haveVc = (Test-Path $vswhere) -and
          (& $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if (-not $haveVc) {
    $f = Get-Installer 'https://aka.ms/vs/17/release/vs_buildtools.exe' $null
    Invoke-Installer $f @('--quiet', '--wait', '--norestart', '--nocache',
                          '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended')
}

Update-Path
if (-not (Have rustup)) {
    # A fixed rustup release and the SHA-256 rustup publishes beside it
    # (rustup-init is not Authenticode-signed).
    $f = Get-Installer 'https://static.rust-lang.org/rustup/archive/1.29.3/x86_64-pc-windows-msvc/rustup-init.exe' `
                       '38027d51d69a5d05493627a0634dbea52d6cd793c8f072d2373d3f4163eec7db' -Unsigned
    # The toolchain itself comes from rust-toolchain.toml at first build.
    Invoke-Installer $f @('-y', '--default-host', 'x86_64-pc-windows-msvc', '--default-toolchain', 'none', '--profile', 'minimal')
    Update-Path
    $env:Path += ";$env:USERPROFILE\.cargo\bin"
}

if (-not (Test-Path 'C:\ov\.git')) {
    git clone https://github.com/danjboyd/openvault C:\ov
}
Push-Location C:\ov
rustup toolchain install       # the version pinned in rust-toolchain.toml
rustup target add x86_64-pc-windows-msvc
Pop-Location

Write-Host ''
Write-Host "TPM: present=$($tpm.TpmPresent) ready=$($tpm.TpmReady) spec=$spec"
# Inside the repo, where rust-toolchain.toml picks the Rust version.
Push-Location C:\ov
$checks = @(
    { git --version },
    { python -V },
    { & 'C:\Strawberry\perl\bin\perl.exe' -v | Select-String 'This is perl' },
    { (Get-Command cmake).Source; cmake --version | Select-Object -First 1 },
    { & "$nasmDir\nasm.exe" -v },
    { rustc -V },
    { cargo -V }
)
$failed = 0
foreach ($c in $checks) {
    $global:LASTEXITCODE = 0
    & $c
    if ($LASTEXITCODE -ne 0) { $failed++ }
}
Pop-Location
if ($failed) { throw "W0 setup: $failed tool check(s) failed" }
Write-Host 'W0 setup: PASS'
