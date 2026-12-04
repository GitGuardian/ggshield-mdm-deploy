<#
.SYNOPSIS
    GitGuardian ggshield - Microsoft Intune deployment script (Windows).
    Deploys ggshield and configures hooks for the signed-in user:
      1. Installs Git (Git for Windows, user scope, via winget) if it is missing
      2. Installs ggshield for the user from the official GitHub release ZIP, after
         verifying its SHA256 and the Authenticode signature (GitGuardian SAS) of its
         executables. Installed in %LOCALAPPDATA%\Programs\ggshield\bin, a stable path
      3. Installs + enables the machine_scan plugin
      4. Installs the global git PRE-COMMIT hook only (optional, see $RequireLogin):
           ggshield install --mode global --hook-type pre-commit
      5. Installs the AI hooks for a configurable list of AI coding assistants ($AiAgents):
           ggshield install --mode global --hook-type <assistant>

    `ggshield machine setup` is NOT used: no pre-push hook, no honeytoken.

    Documentation: intune/README.md in https://github.com/GitGuardian/ggshield-mdm-deploy

.INTUNE SETTINGS
    Devices > Windows > Scripts and remediations > Platform scripts > Add
      - Run this script using the logged on credentials : YES
        (ggshield, the plugin and the global hooks are per-user; nothing needs admin)
      - Enforce script signature check                  : No (or sign it with your own cert)
      - Run script in 64 bit PowerShell Host            : YES
        (ggshield only ships x86_64 builds; a 32-bit host reports PROCESSOR_ARCHITECTURE=x86)

.CONFIGURATION
    Intune platform scripts take no parameters: set the variables in the configuration block
    below. Windows PowerShell 5.1 is the only requirement (no PowerShell 7).

    $GgToken is blank in the repository. Intune stages the script you upload, so the token
    you put in it is distributed to every recipient device and readable there by the user.
    PowerShell script block logging can also capture the configured script. Use a dedicated
    service account token with the `scan` scope only. The token goes into the process
    environment only for `ggshield plugin install`, whose command output is suppressed.

    NOTE: the pre-commit hook runs `ggshield secret scan pre-commit` with the developer's own
    credentials. Until the developer has run `ggshield auth login` once, every `git commit`
    FAILS with "A GitGuardian API key is needed". Roll out the login before or together with
    the hook, or set $RequireLogin = $true. If installation is deferred, change the Intune
    script or policy after the developer signs in to trigger another run.

    Log: %LOCALAPPDATA%\ggshield-intune\deploy.log

    Exit codes: 0 success (pre-commit may be deferred, see $RequireLogin)
                1 missing/invalid setting or unexpected error   2 running as SYSTEM, not as the user
                3 Git install failed                   4 ggshield install failed
                5 plugin install failed                6 pre-commit hook install failed
                7 one or more AI hooks failed
#>

# ---------------------------------------------------------------- configuration
# GitGuardian service account token, scope: scan. Only used to download the
# machine_scan plugin; required the first time (plugin not yet installed for the user).
# Leave blank in source control. See the note above on how Intune distributes it.
$GgToken         = ''
# GitGuardian instance URL, https only. '' = leave ggshield's configuration alone (US SaaS
# unless the user configured another instance). e.g. 'https://dashboard.eu1.gitguardian.com'
# or your self-hosted URL. A value is validated and saved with `ggshield config set instance`.
$Instance        = ''
# ggshield version to install: 'X.Y.Z' or 'vX.Y.Z', minimum 1.55.0 (Kiro and Junie hooks).
# '' = latest release at the time of the FIRST install; an existing install >= 1.55.0 is kept
# (no automatic upgrade). Set a version to move every device to exactly that version.
$GgshieldVersion = ''
# $true = only install the pre-commit hook if the developer is already logged in to
# ggshield. Does not affect AI hooks: they fail open (warn, don't block) until login.
$RequireLogin    = $false
# AI assistants to install the AI hook for, space- or comma-separated. 'none' = skip.
# Assistants not installed yet are still configured, so the hook is ready when the
# developer installs them.
$AiAgents        = 'claude-code codex copilot cursor vscode vibe junie kiro'
# ------------------------------------------------------------------------------

# ------------------------------------------------------------------- helpers
# Everything below is a function so that test/ggshield_intune_deploy.tests.ps1 can load the
# definitions without running a deployment. State lives in $script:S (see Initialize-State).

function Initialize-State([hashtable]$Config) {
    $local = $env:LOCALAPPDATA
    if (-not $local) { $local = [Environment]::GetFolderPath('LocalApplicationData') }
    $script:S = @{
        Config           = $Config
        LocalAppData     = $local
        ZipDir           = Join-Path (Join-Path $local 'Programs') 'ggshield'  # same parent as GitGuardian's install.ps1
        BinDir           = Join-Path (Join-Path (Join-Path $local 'Programs') 'ggshield') 'bin'  # managed install, path never changes
        MinVersion       = [version]'1.55.0'   # Kiro and Junie hooks arrived in 1.55
        Repo             = 'GitGuardian/ggshield'
        SignerName       = 'GitGuardian SAS'   # Authenticode SimpleName of the release binaries
        DefaultInstance  = 'https://dashboard.gitguardian.com'
        SupportedAiAgents = @('claude-code', 'codex', 'copilot', 'cursor', 'vscode', 'vibe', 'junie', 'kiro')
        GG               = $null               # ggshield.exe in use (always signature-checked)
        Git              = $null
        Trusted          = @{}                 # exe path -> fingerprint of the verified executables
        ExitCode         = 0
    }
}

function Say([string]$Message) { Write-Host "[$(Get-Date -Format s)] [ggshield-deploy] $Message" }

# Stops the script with the given exit code (caught in Invoke-Deployment).
function Die([int]$Code, [string]$Message) {
    $script:S.ExitCode = $Code
    throw $Message
}

# Sets process environment variables (value $null removes one: a $null passed to the .NET
# setter can bind as an empty string, which is a different thing). Returns the previous
# values for Pop-Env.
function Set-ProcessEnv([string]$Name, $Value) {
    if ($null -eq $Value) { Remove-Item -LiteralPath "Env:$Name" -ErrorAction SilentlyContinue }
    else { [Environment]::SetEnvironmentVariable($Name, [string]$Value, 'Process') }
}

function Push-Env([hashtable]$Vars) {
    $saved = @{}
    foreach ($name in @($Vars.Keys)) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        Set-ProcessEnv $name $Vars[$name]
    }
    return $saved
}

function Pop-Env([hashtable]$Saved) {
    foreach ($name in @($Saved.Keys)) { Set-ProcessEnv $name $Saved[$name] }
}

# Windows-only lookups, isolated so tests can replace them.
function Get-UserPath { return [Environment]::GetEnvironmentVariable('Path', 'User') }
function Get-MachinePath { return [Environment]::GetEnvironmentVariable('Path', 'Machine') }
function Set-UserPath([string]$Value) { [Environment]::SetEnvironmentVariable('Path', $Value, 'User') }
function Get-CurrentIdentityInfo {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    return [pscustomobject]@{ Name = $me.Name; IsSystem = $me.IsSystem }
}

function Update-SessionPath {
    $env:Path = (Get-MachinePath) + ';' + (Get-UserPath) + ';' + $env:Path
}

# Full path of an executable found on PATH, or $null.
function Find-Executable([string]$Name) {
    $cmd = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

# Runs a native command, echoes its output (stdout + stderr) unless -Quiet, returns
# its exit code and output. Native stderr must not trip $ErrorActionPreference = 'Stop'
# (Windows PowerShell 5.1 behaviour).
function Invoke-Native([string]$Exe, [string[]]$Arguments, [switch]$Quiet) {
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = $null
    $out = @()
    $started = $true
    try { $out = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" }) }
    catch { $started = $false; $out = @("$($_.Exception.Message)") }
    finally { $ErrorActionPreference = $eap }
    $code = $global:LASTEXITCODE
    if (-not $started) { $code = -1 }
    elseif ($null -eq $code) { $code = 0 }
    if (-not $Quiet) { $out | ForEach-Object { Write-Host "    $_" } }
    return [pscustomobject]@{ Code = $code; Output = ($out -join "`n") }
}

# ----- release binary trust
# Returns $null when $Path is an Authenticode-valid binary signed by GitGuardian SAS, else
# the reason it is not. The signer is compared on the certificate's SimpleName (its CN),
# exactly: a substring match would also accept "Evil, O=GitGuardian".
function Get-SignatureProblem([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'file not found' }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ("$($sig.Status)" -ne 'Valid') { return "Authenticode status is $($sig.Status)" }
    $cert = $sig.SignerCertificate
    if (-not $cert) { return 'no signer certificate' }
    $name = $cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($name -cne $script:S.SignerName) { return "signed by '$name', expected '$($script:S.SignerName)'" }
    return $null
}

# ggshield.exe is a small dispatcher that starts ggshield-py.exe (GitGuardian signs both), so
# every executable in the install folder must pass before either is run. $null when all do.
function Get-InstallSignatureProblem([string]$Exe) {
    $problem = Get-SignatureProblem $Exe
    if ($problem) { return "$(Split-Path $Exe -Leaf): $problem" }
    foreach ($other in @(Get-ChildItem -LiteralPath (Split-Path $Exe -Parent) -Filter '*.exe' -File -ErrorAction SilentlyContinue)) {
        if ($other.Name -ieq (Split-Path $Exe -Leaf)) { continue }
        $problem = Get-SignatureProblem $other.FullName
        if ($problem) { return "$($other.Name): $problem" }
    }
    return $null
}

# Fingerprint of the executables, to know whether a verified result still holds.
function Get-InstallStamp([string]$Exe) {
    $parts = @()
    foreach ($f in @(Get-ChildItem -LiteralPath (Split-Path $Exe -Parent) -Filter '*.exe' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
        $parts += "$($f.Name)|$($f.Length)|$($f.LastWriteTimeUtc.Ticks)"
    }
    return ($parts -join ';')
}

# Every ggshield execution goes through here, so that no binary runs before its signature is
# checked (a verified result is cached for as long as the executables are unchanged).
function Invoke-GGExe([string]$Exe, [string[]]$Arguments, [switch]$Quiet) {
    $stamp = if (Test-Path -LiteralPath $Exe -PathType Leaf) { Get-InstallStamp $Exe } else { '' }
    $key = "$Exe".ToLowerInvariant()
    if (-not $stamp -or $script:S.Trusted[$key] -ne $stamp) {
        $problem = Get-InstallSignatureProblem $Exe
        if ($problem) { Die 4 "Refusing to run ${Exe}: $problem." }
        $script:S.Trusted[$key] = $stamp
    }
    return (Invoke-Native $Exe $Arguments -Quiet:$Quiet)
}

function Invoke-GG([string[]]$Arguments, [switch]$Quiet) {
    if (-not $script:S.GG) { throw 'internal error: ggshield.exe not resolved yet' }
    return (Invoke-GGExe $script:S.GG $Arguments -Quiet:$Quiet)
}

function Get-GGVersion([string]$Exe) {
    $r = Invoke-GGExe $Exe @('--version') -Quiet
    if ($r.Code -ne 0) { return $null }
    $m = [regex]::Match($r.Output, 'version\s+(\d+\.\d+\.\d+)')
    if (-not $m.Success) { $m = [regex]::Match($r.Output, '(\d+\.\d+\.\d+)') }
    if ($m.Success) { return [version]$m.Groups[1].Value }
    return $null
}

# ----- settings validation
# '' -> $null (latest). 'X.Y.Z' / 'vX.Y.Z' -> [version], at least MinVersion.
function ConvertTo-PinnedVersion([string]$Raw) {
    $v = "$Raw".Trim()
    if (-not $v) { return $null }
    $m = [regex]::Match($v, '^[vV]?(\d+)\.(\d+)\.(\d+)$')
    if (-not $m.Success) {
        Die 1 "Invalid `$GgshieldVersion '$v': use X.Y.Z or vX.Y.Z (no pre-release), or '' for the latest release."
    }
    $ver = [version]"$($m.Groups[1].Value).$($m.Groups[2].Value).$($m.Groups[3].Value)"
    if ($ver -lt $script:S.MinVersion) {
        Die 1 "`$GgshieldVersion $ver is older than the supported minimum $($script:S.MinVersion)."
    }
    return $ver
}

# '' -> $null. Otherwise an https URL without credentials, query or fragment.
function ConvertTo-InstanceUrl([string]$Raw) {
    $v = "$Raw".Trim()
    if (-not $v) { return $null }
    $uri = $null
    if ($v -match '\s' -or -not [Uri]::TryCreate($v, [UriKind]::Absolute, [ref]$uri)) {
        Die 1 'Invalid $Instance: expected an absolute https:// URL.'
    }
    if ($uri.Scheme -ne 'https') { Die 1 "Invalid `$Instance: the scheme must be https, not '$($uri.Scheme)'." }
    if (-not $uri.Host) { Die 1 'Invalid $Instance: no host in the URL.' }
    if ($uri.UserInfo) { Die 1 'Invalid $Instance: the URL must not contain credentials.' }
    if ($uri.Query -or $uri.Fragment) { Die 1 'Invalid $Instance: the URL must not contain a query or fragment.' }
    return $v.TrimEnd('/')
}

# ----- installed release
function ConvertTo-CanonPath([string]$Path) { return $Path.Replace('\', '/').TrimEnd('/') }

# Never invokes the binary unless its signature is valid.
function Test-ExistingInstall([string]$Exe) {
    $problem = Get-InstallSignatureProblem $Exe
    if ($problem) {
        Say "WARNING: existing $Exe is not trusted ($problem); it will be replaced and was not run."
        return [pscustomobject]@{ Usable = $false; Version = $null }
    }
    $ver = Get-GGVersion $Exe
    if (-not $ver) {
        Say "WARNING: existing $Exe does not report a version; it will be replaced."
        return [pscustomobject]@{ Usable = $false; Version = $null }
    }
    return [pscustomobject]@{ Usable = $true; Version = $ver }
}

# GitHub API wrappers (replaced in tests).
function Invoke-GitHubApi([string]$Uri) {
    $ProgressPreference = 'SilentlyContinue'
    try { return (Invoke-RestMethod -Uri $Uri -Headers @{ Accept = 'application/vnd.github+json' } -TimeoutSec 60) }
    catch { Die 4 "GitHub API request failed ($Uri): $($_.Exception.Message). Unauthenticated requests are rate limited per source IP." }
}

function Save-Url([string]$Uri, [string]$OutFile) {
    $ProgressPreference = 'SilentlyContinue'   # the progress bar makes Windows PowerShell 5.1 downloads very slow
    Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile -TimeoutSec 300
}

# Release tag, asset name, download URL and the SHA256 GitHub computed for the asset.
# Fails closed when the digest is missing.
function Get-ReleaseInfo($Pin) {
    $api = "https://api.github.com/repos/$($script:S.Repo)/releases"
    $rel = Invoke-GitHubApi $(if ($Pin) { "$api/tags/v$Pin" } else { "$api/latest" })
    if ($rel.draft -or $rel.prerelease) { Die 4 "Release $($rel.tag_name) is a draft or pre-release; refusing it." }
    $m = [regex]::Match("$($rel.tag_name)", '^v(\d+\.\d+\.\d+)$')
    if (-not $m.Success) { Die 4 "Unexpected release tag '$($rel.tag_name)'." }
    $ver = [version]$m.Groups[1].Value
    if ($Pin -and $ver -ne $Pin) { Die 4 "GitHub returned release $ver while $Pin was requested." }
    if ($ver -lt $script:S.MinVersion) { Die 4 "Release $ver is older than the supported minimum $($script:S.MinVersion)." }
    $asset = "ggshield-$ver-x86_64-pc-windows-msvc.zip"
    $entry = @($rel.assets | Where-Object { $_.name -ceq $asset })
    if ($entry.Count -ne 1) { Die 4 "Release $ver has no $asset asset." }
    $d = [regex]::Match("$($entry[0].digest)", '^sha256:([0-9a-fA-F]{64})$')
    if (-not $d.Success) { Die 4 "GitHub reports no SHA256 digest for $asset; refusing to install an unverified download." }
    return [pscustomobject]@{
        Version = $ver
        Asset   = $asset
        Sha256  = $d.Groups[1].Value.ToLowerInvariant()
        Url     = "https://github.com/$($script:S.Repo)/releases/download/v$ver/$asset"
    }
}

function Expand-Zip([string]$Zip, [string]$Destination) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $Destination)
}

# Removes what a killed or failed run left in the install folder.
function Remove-InstallLeftovers {
    $zipDir = $script:S.ZipDir
    if (-not (Test-Path -LiteralPath $zipDir -PathType Container)) { return }
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-1)
    foreach ($d in @(Get-ChildItem -LiteralPath $zipDir -Directory -Force -ErrorAction SilentlyContinue)) {
        # a recent staging folder may belong to a run still in progress
        $stale = ($d.Name -like '.old-*') -or (($d.Name -like '.staging-*') -and ($d.LastWriteTimeUtc -lt $cutoff))
        if ($stale) { Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# A running ggshield (assistant hooks start it on every prompt) can hold the folder for a
# moment; retry before giving up.
function Move-DirectoryWithRetry([string]$From, [string]$To) {
    for ($attempt = 1; ; $attempt++) {
        try { Move-Item -LiteralPath $From -Destination $To -ErrorAction Stop; return }
        catch {
            if ($attempt -ge 4) { throw }
            Start-Sleep -Seconds 3
        }
    }
}

# Downloads, verifies and installs a release into the stable folder $BinDir. Everything happens
# in a unique staging folder first; the current installation is only touched once the new
# binaries passed the SHA256, signature and version checks, and is put back if the final move
# fails. Returns the path of the installed ggshield.exe.
function Install-GGRelease($Pin) {
    if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
        Die 4 "Unsupported architecture '$env:PROCESSOR_ARCHITECTURE'. Run the script in the 64-bit PowerShell host."
    }
    $rel = Get-ReleaseInfo $Pin
    Say "Installing ggshield $($rel.Version) from the official GitHub release..."
    $zipDir = $script:S.ZipDir
    $stage = Join-Path $zipDir ('.staging-' + [guid]::NewGuid().ToString('N'))
    try {
        try { New-Item -ItemType Directory -Path $stage -Force | Out-Null }
        catch { Die 4 "Could not create $stage : $($_.Exception.Message)" }
        $zip = Join-Path $stage $rel.Asset
        try { Save-Url $rel.Url $zip }
        catch { Die 4 "Download of $($rel.Url) failed: $($_.Exception.Message)" }
        try { $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() }
        catch { Die 4 "Could not hash the download: $($_.Exception.Message)" }
        if ($actual -ne $rel.Sha256) { Die 4 "SHA256 mismatch for $($rel.Asset): expected $($rel.Sha256), got $actual." }
        Say 'SHA256 OK.'
        $extract = Join-Path $stage 'extract'
        try { Expand-Zip $zip $extract }
        catch { Die 4 "Could not extract $($rel.Asset): $($_.Exception.Message)" }
        $folder = "ggshield-$($rel.Version)-x86_64-pc-windows-msvc"
        $staged = Join-Path $extract $folder
        $stagedExe = Join-Path $staged 'ggshield.exe'
        if (-not (Test-Path -LiteralPath $stagedExe -PathType Leaf)) { Die 4 "$($rel.Asset) does not contain $folder\ggshield.exe." }
        $problem = Get-InstallSignatureProblem $stagedExe
        if ($problem) { Die 4 "Signature check failed for the downloaded ggshield: $problem." }
        Say 'Signature OK (GitGuardian SAS).'
        $ver = Get-GGVersion $stagedExe
        if ($ver -ne $rel.Version) { Die 4 "The downloaded ggshield.exe reports version '$ver', expected $($rel.Version)." }

        $final = $script:S.BinDir
        $backup = $null
        if (Test-Path -LiteralPath $final) {
            $backup = Join-Path $zipDir ('.old-' + [guid]::NewGuid().ToString('N'))
            try { Move-DirectoryWithRetry $final $backup }
            catch { Die 4 "Could not replace $final (a ggshield process is probably running): $($_.Exception.Message)" }
        }
        try { Move-DirectoryWithRetry $staged $final }
        catch {
            $why = $_.Exception.Message
            if ($backup) {
                try { Move-DirectoryWithRetry $backup $final }
                catch { Say "ERROR: could not restore the previous ggshield from $backup : $($_.Exception.Message)" }
            }
            Die 4 "Could not move the new ggshield into place: $why"
        }
        if ($backup) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue }
        return (Join-Path $final 'ggshield.exe')
    }
    finally { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}

# Puts the install folder first on the user PATH. The rest of the PATH, including other
# ggshield installs, is kept as is. Does nothing when it is already right.
function Update-UserPath([string]$BinDir) {
    $bin = ConvertTo-CanonPath $BinDir
    $user = Get-UserPath
    $keep = @()
    foreach ($e in @("$user" -split ';')) {
        if (-not $e.Trim()) { continue }
        if ((ConvertTo-CanonPath $e) -ieq $bin) { continue }
        $keep += $e
    }
    $wanted = (@($BinDir) + $keep) -join ';'
    if ($wanted -ne "$user") {
        Say "Updating the user PATH ($BinDir first)."
        Set-UserPath $wanted
    }
    $env:Path = "$BinDir;$env:Path"
}

# ----- git hooks
function Get-GlobalHooksPath {
    $r = Invoke-Native $script:S.Git @('config', '--global', '--type=path', 'core.hooksPath') -Quiet
    $hp = $r.Output.Trim()
    if ($r.Code -ne 0 -or -not $hp) { return [pscustomobject]@{ Configured = $false; Dir = $null; Hook = $null; Relative = $false } }
    $relative = -not [IO.Path]::IsPathRooted($hp)
    return [pscustomobject]@{ Configured = $true; Dir = $hp; Hook = (Join-Path $hp 'pre-commit'); Relative = $relative }
}

function Test-GGPreCommit([string]$Hook) {
    return [bool]($Hook -and (Test-Path -LiteralPath $Hook -PathType Leaf) -and
                  (Select-String -LiteralPath $Hook -Pattern 'ggshield secret scan pre-commit' -SimpleMatch -Quiet))
}

# $true when git runs the hook with a POSIX shell, i.e. when appending ggshield's shell
# snippet or a PATH line cannot corrupt it: a text file with no shebang or with an sh-family
# one. Python, PowerShell, Node... hooks and binaries are not.
function Test-ShellHookBytes([byte[]]$Bytes) {
    $head = [Math]::Min($Bytes.Length, 4096)
    for ($i = 0; $i -lt $head; $i++) { if ($Bytes[$i] -eq 0) { return $false } }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { return $false }
    if ($Bytes.Length -lt 2 -or $Bytes[0] -ne 0x23 -or $Bytes[1] -ne 0x21) { return $true }
    $end = 2
    while ($end -lt $Bytes.Length -and $end -lt 512 -and $Bytes[$end] -ne 10 -and $Bytes[$end] -ne 13) { $end++ }
    $line = [Text.Encoding]::GetEncoding(28591).GetString($Bytes, 2, $end - 2).Trim()
    $tokens = @($line -split '\s+' | Where-Object { $_ })
    if ($tokens.Count -eq 0) { return $false }
    $prog = ($tokens[0] -split '[\\/]')[-1] -replace '\.exe$', ''
    if ($prog -eq 'env') {
        $prog = ''
        foreach ($t in @($tokens | Select-Object -Skip 1)) {
            if ($t.StartsWith('-') -or $t.Contains('=')) { continue }
            $prog = ($t -split '[\\/]')[-1] -replace '\.exe$', ''
            break
        }
    }
    return (@('sh', 'bash', 'dash', 'ash', 'ksh', 'zsh') -contains $prog)
}

# Writes through a temporary file in the same folder, so a failure cannot leave a truncated file.
function Write-FileBytes([string]$Path, [byte[]]$Bytes) {
    $tmp = "$Path.tmp-" + [guid]::NewGuid().ToString('N')
    try {
        [IO.File]::WriteAllBytes($tmp, $Bytes)
        [IO.File]::Replace($tmp, $Path, [NullString]::Value)
    }
    finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }
}

function Get-Latin1Encoding { return [Text.Encoding]::GetEncoding(28591) }

# C:\Users\x\AppData\Local\Programs\ggshield\bin -> /c/Users/x/AppData/Local/Programs/ggshield/bin
function ConvertTo-ShPath([string]$WinPath) {
    $p = $WinPath.Replace('\', '/').TrimEnd('/')
    $m = [regex]::Match($p, '^([A-Za-z]):(.*)$')
    if ($m.Success) { $p = '/' + $m.Groups[1].Value.ToLowerInvariant() + $m.Groups[2].Value }
    return $p
}

# Makes the global pre-commit hook run reliably under Git for Windows' sh. Returns what it did.
#  - Line endings: ggshield is a Windows program and writes the hook with CRLF, which sh cannot
#    run (`then\r`, `fi\r`: syntax error). Every CRLF becomes LF, in the shebang, ggshield's block
#    and any hook of the user's that ggshield was appended to.
#  - PATH: the hook calls a bare `ggshield`, found through PATH. Terminals and IDEs opened
#    before the install still have the old PATH, so the hook fails with "ggshield: command not
#    found" until they are restarted. A line right after the shebang falls back to the install
#    folder. ggshield's own block (marker + stamp) is left untouched, so `ggshield install`
#    still recognises the hook.
# Done at byte level (Latin-1 round trip): every other byte of the hook, e.g. an accented
# character in the user's comments, is written back as it was. A hook that is not a shell script
# (Python, PowerShell, a binary...) is not touched at all.
function Update-ShellHook([string]$Hook) {
    $result = [pscustomobject]@{ Skipped = $false; LineEndingsFixed = $false; FallbackAdded = $false }
    $bytes = [IO.File]::ReadAllBytes($Hook)
    if (-not (Test-ShellHookBytes $bytes)) { $result.Skipped = $true; return $result }
    $latin = Get-Latin1Encoding
    $text = $latin.GetString($bytes)
    $normalized = $text.Replace("`r`n", "`n")
    if ($normalized -ne $text) { $result.LineEndingsFixed = $true; $text = $normalized }

    $tag = '# ggshield-intune-deploy: PATH fallback'
    if (-not $text.Contains($tag)) {
        $bin = (ConvertTo-ShPath $script:S.BinDir).Replace("'", "'\''")
        $line = "$tag (terminals and IDEs opened before the install)`n" +
                "command -v ggshield >/dev/null 2>&1 || { [ -x '$bin/ggshield.exe' ] && PATH='$bin':`"`$PATH`"; }`n"
        $line = $latin.GetString((New-Object Text.UTF8Encoding $false).GetBytes($line))   # the path may be non-ASCII
        if ($text.StartsWith('#!')) {
            $nl = $text.IndexOf("`n")
            if ($nl -ge 0) { $text = $text.Insert($nl + 1, $line) } else { $text = $text + "`n" + $line }
        }
        else { $text = $line + $text }
        $result.FallbackAdded = $true
    }
    if ($result.LineEndingsFixed -or $result.FallbackAdded) { Write-FileBytes $Hook $latin.GetBytes($text) }
    return $result
}

# ggshield writes the Claude Code hook command with a native path (C:\Users\...\ggshield.exe).
# Claude Code runs hook commands with Git Bash, which eats the backslashes as escapes:
# "C:Usersx...ggshield.exe: command not found", and the hook never scans. Rewrites the
# ggshield commands in ~/.claude/settings.json with forward slashes, which Git Bash, cmd and
# PowerShell all accept. Only JSON string values that are ggshield's ai-hook command are
# touched; the rest of the file is left byte for byte (BOM and line endings included).
# `ggshield install` puts the backslashes back each time it runs, so this runs after it, on
# every deployment. Returns the number of commands rewritten.
function Repair-ClaudeHookCommand([string]$Settings) {
    if (-not (Test-Path -LiteralPath $Settings -PathType Leaf)) { return 0 }
    $bytes = [IO.File]::ReadAllBytes($Settings)
    $bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $skip = if ($bom) { 3 } else { 0 }
    try { $text = (New-Object Text.UTF8Encoding $false, $true).GetString($bytes, $skip, $bytes.Length - $skip) }
    catch { Say "WARNING: $Settings is not valid UTF-8; Claude Code hook left unchanged."; return 0 }
    $pattern = '("command"\s*:\s*")((?:[^"\\]|\\.)*ggshield(?:[^"\\]|\\.)* secret scan ai-hook)"'
    $sb = New-Object Text.StringBuilder
    $pos = 0
    $count = 0
    foreach ($m in [regex]::Matches($text, $pattern)) {
        $old = $m.Groups[2].Value
        # in JSON "\\" is one backslash (-> /); a \" around a quoted path stays
        $new = $old.Replace('\\', '/')
        [void]$sb.Append($text.Substring($pos, $m.Index - $pos))
        [void]$sb.Append($m.Groups[1].Value + $new + '"')
        $pos = $m.Index + $m.Length
        if ($new -ne $old) { $count++ }
    }
    if ($count -eq 0) { return 0 }
    [void]$sb.Append($text.Substring($pos))
    $out = (New-Object Text.UTF8Encoding $false).GetBytes($sb.ToString())
    if ($bom) { $out = [byte[]](@(0xEF, 0xBB, 0xBF) + $out) }
    Write-FileBytes $Settings $out
    return $count
}

# ----- machine_scan plugin
# Missing | Disabled | Unhealthy (enabled but failed to load / not loaded) | Healthy
function Get-PluginState([string]$Name) {
    $r = Invoke-GG @('plugin', 'list') -Quiet
    if ($r.Code -ne 0) { Die 5 "ggshield plugin list failed (exit code $($r.Code))." }
    foreach ($line in @($r.Output -split "`r?`n")) {
        $m = [regex]::Match($line, '^\s*' + [regex]::Escape($Name) + ':\s*(.*)$')
        if (-not $m.Success) { continue }
        $status = $m.Groups[1].Value
        if ($status -match 'FAILED TO LOAD|not loaded') { return 'Unhealthy' }
        if ($status -match '(^|,\s*)disabled\s*(,|$)') { return 'Disabled' }
        if ($status -match '(^|,\s*)enabled\s*(,|$)') { return 'Healthy' }
        return 'Unhealthy'
    }
    return 'Missing'
}

# The token is in the environment only for the duration of `plugin install`, scoped to the
# configured instance (or the US SaaS default) so neither the user's config nor an inherited
# GITGUARDIAN_INSTANCE / GITGUARDIAN_API_URL can redirect it. The command's output is never
# logged while the token is available: it could echo it.
function Install-MachineScanPlugin([string]$Instance) {
    $token = "$($script:S.Config.GgToken)".Trim()
    if (-not $token) { Die 1 'Set $GgToken (service account token, scope: scan) - needed to install machine_scan.' }
    $scope = if ($Instance) { $Instance } else { $script:S.DefaultInstance }
    Say 'Installing machine_scan plugin...'
    $saved = Push-Env @{ GITGUARDIAN_API_KEY = $token; GITGUARDIAN_INSTANCE = $scope; GITGUARDIAN_API_URL = $null }
    try { $code = (Invoke-GG @('plugin', 'install', 'machine_scan') -Quiet 6>$null).Code }
    finally { Pop-Env $saved }
    if ($code -ne 0) {
        Die 5 "machine_scan plugin install failed (exit code $code; output not logged because it may contain the token). Check the token's 'scan' scope and the network."
    }
}

function Initialize-MachineScan([string]$Instance) {
    $state = Get-PluginState 'machine_scan'
    if ($state -eq 'Healthy') { Say 'machine_scan plugin already installed.'; return }
    if ($state -eq 'Missing' -or $state -eq 'Unhealthy') {
        if ($state -eq 'Unhealthy' -and -not "$($script:S.Config.GgToken)".Trim()) {
            Die 5 'machine_scan is installed but not loading, and no $GgToken is set to reinstall it.'
        }
        Install-MachineScanPlugin $Instance
        $state = Get-PluginState 'machine_scan'
    }
    if ($state -eq 'Disabled') {
        if ((Invoke-GG @('plugin', 'enable', 'machine_scan')).Code -ne 0) { Say "Note: 'plugin enable' returned non-zero." }
        $state = Get-PluginState 'machine_scan'
    }
    if ($state -ne 'Healthy') { Die 5 "machine_scan is not enabled and loaded after install (state: $state)." }
    Say 'machine_scan plugin ready.'
}

# ----- pre-commit hook
# Returns $true when the hook is active, $false when deferred ($RequireLogin and not logged in).
function Install-PreCommitHook {
    if ($script:S.Config.RequireLogin -and (Invoke-GG @('api-status')).Code -ne 0) {
        Say "Developer $env:USERNAME is not logged in to ggshield yet - pre-commit hook deferred."
        Say "After 'ggshield auth login', update the Intune script or policy to rerun deployment and install the hook."
        return $false
    }

    # Respect an existing global core.hooksPath:
    #  - our hook already there      -> nothing to do (re-runs are idempotent)
    #  - someone else's pre-commit   -> --append (keeps their hook, adds ggshield)
    #  - nothing configured          -> ggshield sets core.hooksPath to
    #                                   %LOCALAPPDATA%\GitGuardian\ggshield\git-hooks
    $hp = Get-GlobalHooksPath
    if ($hp.Relative) {
        Die 6 ("Global core.hooksPath is relative ('$($hp.Dir)'): git resolves it against each repository, so the global hook cannot be managed. " +
               'Set an absolute path (git config --global core.hooksPath <absolute path>) and run the script again.')
    }
    if (Test-GGPreCommit $hp.Hook) {
        Say "pre-commit hook already present: $($hp.Hook)"
    }
    else {
        $hookArgs = @('install', '--mode', 'global', '--hook-type', 'pre-commit')
        if ($hp.Configured -and (Test-Path -LiteralPath $hp.Hook -PathType Leaf)) {
            if (-not (Test-ShellHookBytes ([IO.File]::ReadAllBytes($hp.Hook)))) {
                Die 6 "The existing pre-commit hook $($hp.Hook) is not a shell script, so ggshield cannot be appended to it. It was left unchanged. Convert it to a shell script or remove it, then run the script again."
            }
            Say "existing pre-commit hook found, appending ggshield: $($hp.Hook)"
            $hookArgs += '--append'
        }
        Say 'Installing global pre-commit hook...'
        if ((Invoke-GG $hookArgs).Code -ne 0) { Die 6 'ggshield install --hook-type pre-commit failed (see log).' }
    }

    $hp = Get-GlobalHooksPath
    if ($hp.Relative -or -not (Test-GGPreCommit $hp.Hook)) { Die 6 'pre-commit hook not found after install.' }
    $fix = Update-ShellHook $hp.Hook
    if ($fix.Skipped) { Say 'WARNING: the pre-commit hook is not a shell script; line endings and PATH fallback left as they are (open a new terminal after install).' }
    if ($fix.LineEndingsFixed) { Say 'Converted the hook to LF line endings (sh cannot run CRLF scripts).' }
    if ($fix.FallbackAdded) { Say 'Added PATH fallback to the hook (no terminal restart needed).' }
    Say "pre-commit hook active: $($hp.Hook)"
    return $true
}

# ----- main
function Invoke-Deployment([hashtable]$Config) {
    Initialize-State $Config
    $saved = $null
    $deploymentLock = $null
    try {
        $ErrorActionPreference = 'Stop'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        # ------------------------------------------------------------ pre-flight
        Say 'Starting GitGuardian ggshield deployment'
        $me = Get-CurrentIdentityInfo
        if ($me.IsSystem) {
            Die 2 'Running as SYSTEM. In Intune, set "Run this script using the logged on credentials" to Yes.'
        }
        Say "User: $($me.Name)"
        $pin = ConvertTo-PinnedVersion $Config.GgshieldVersion
        $instance = ConvertTo-InstanceUrl $Config.Instance

        # Intune and a manual run can overlap. Keep the handle through the install and hook updates.
        $lockPath = Join-Path $script:S.LocalAppData 'ggshield-intune-deploy.lock'
        try { $deploymentLock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None') }
        catch [IO.IOException] { Die 1 "Could not lock this user's ggshield deployment: $($_.Exception.Message)" }

        # Never read a repository .env (ggshield loads it with override), and ignore a token
        # inherited from the environment: only the one in the configuration block is used.
        # An explicit instance also wins over an inherited GITGUARDIAN_INSTANCE / API URL, so
        # every check below (login status, hooks) talks to the instance that was configured.
        $envVars = @{ GITGUARDIAN_API_KEY = $null; GITGUARDIAN_DONT_LOAD_ENV = '1' }
        if ($instance) { $envVars.GITGUARDIAN_INSTANCE = $instance; $envVars.GITGUARDIAN_API_URL = $null }
        $saved = Push-Env $envVars

        # ------------------------------------------------------------ 1. Git
        Update-SessionPath
        $script:S.Git = Find-Executable 'git'
        if ($script:S.Git) {
            Say 'Git already present - skipping.'
        }
        else {
            $winget = Find-Executable 'winget'
            if (-not $winget) {
                $winget = Join-Path $script:S.LocalAppData 'Microsoft\WindowsApps\winget.exe'
                if (-not (Test-Path -LiteralPath $winget)) { Die 3 'Git is missing and winget (App Installer) is not available. Deploy Git for Windows first.' }
            }
            Say 'Git not found - installing Git for Windows with winget (user scope)...'
            $r = Invoke-Native $winget @('install', '--id', 'Git.Git', '-e', '--silent', '--scope', 'user',
                                         '--accept-package-agreements', '--accept-source-agreements')
            Update-SessionPath
            $script:S.Git = Find-Executable 'git'
            if (-not $script:S.Git) { Die 3 "Git install failed (winget exit code $($r.Code))." }
            Say 'Git installed.'
        }

        # ------------------------------------------------------------ 2. ggshield (official release ZIP)
        # Managed install: always $BinDir. Other ggshield installs (GitGuardian's own install.ps1
        # puts versioned folders next to it) are separate: never run, modified or removed here.
        $exe = Join-Path $script:S.BinDir 'ggshield.exe'
        $needInstall = $true
        if (Test-Path -LiteralPath $exe -PathType Leaf) {
            $info = Test-ExistingInstall $exe
            if ($info.Usable) {
                if ($pin) { $needInstall = ($info.Version -ne $pin) }
                else { $needInstall = ($info.Version -lt $script:S.MinVersion) }
                if (-not $needInstall) { Say "ggshield $($info.Version) already installed - skipping." }
            }
        }
        if ($needInstall) { $script:S.GG = Install-GGRelease $pin }
        else { $script:S.GG = $exe }
        Remove-InstallLeftovers

        $current = Get-GGVersion $script:S.GG
        if (-not $current -or $current -lt $script:S.MinVersion) { Die 4 "ggshield $current is older than $($script:S.MinVersion)." }
        if ($pin -and $current -ne $pin) { Die 4 "ggshield $current is installed, expected $pin." }
        Say "ggshield $current ready at $($script:S.GG)"

        Update-UserPath $script:S.BinDir

        # New Windows processes search the machine PATH before the user PATH.
        $sessionPath = $env:Path
        try {
            $env:Path = Get-MachinePath
            $resolved = Find-Executable 'ggshield'
        }
        finally { $env:Path = $sessionPath }
        if ($resolved -and (ConvertTo-CanonPath $resolved) -ine (ConvertTo-CanonPath $script:S.GG)) {
            Say "WARNING: PATH resolves ggshield to $resolved (not $($script:S.GG)). Consider removing it."
        }

        if ($instance) {
            Say "Setting the ggshield instance to $instance..."
            if ((Invoke-GG @('config', 'set', 'instance', $instance)).Code -ne 0) { Die 1 'ggshield config set instance failed (see log).' }
        }

        # ------------------------------------------------------------ 3. machine_scan plugin
        Initialize-MachineScan $instance

        # ------------------------------------------------------------ 4. Global pre-commit hook only
        $preCommitActive = Install-PreCommitHook

        # ------------------------------------------------------------ 5. AI hooks
        # One `ggshield install --mode global --hook-type <assistant>` per assistant.
        # Each call merges ggshield's entries into the assistant's user config (e.g.
        # ~/.claude/settings.json, ~/.cursor/hooks.json) without removing existing
        # settings, and is a no-op when the hook is already there.
        # ggshield may print a deprecation warning for these per-assistant calls.
        $aiFailed = $false
        $agents = "$($Config.AiAgents)".Trim().ToLowerInvariant()
        if (-not $agents -or $agents -eq 'none') {
            Say 'AI hooks skipped ($AiAgents = none).'
        }
        else {
            foreach ($agent in @($agents -split '[\s,]+' | Where-Object { $_ })) {
                if ($script:S.SupportedAiAgents -notcontains $agent) {
                    Say "WARNING: unknown AI assistant '$agent' - skipped."
                    $aiFailed = $true
                    continue
                }
                Say "Installing AI hook for $agent..."
                if ((Invoke-GG @('install', '--mode', 'global', '--hook-type', $agent)).Code -ne 0) {
                    Say "ERROR: AI hook install failed for $agent."
                    $aiFailed = $true
                }
                elseif ($agent -eq 'claude-code') {
                    $n = Repair-ClaudeHookCommand (Join-Path (Join-Path $env:USERPROFILE '.claude') 'settings.json')
                    if ($n) { Say "Rewrote $n Claude Code hook command(s) with forward slashes (Git Bash)." }
                }
            }
        }

        if ($preCommitActive) {
            Say "Reminder: commits are blocked until $env:USERNAME runs 'ggshield auth login' once."
        }
        if ($aiFailed) { Die 7 'One or more AI hooks failed (see log).' }
        Say 'Done.'
    }
    catch {
        if ($script:S.ExitCode -eq 0) { $script:S.ExitCode = 1 }
        Say "ERROR: $($_.Exception.Message)"
    }
    finally {
        if ($deploymentLock) { $deploymentLock.Dispose() }
        if ($saved) { Pop-Env $saved }
    }
}

# ------------------------------------------------------------------- entry point
$LogDir = Join-Path $(if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }) 'ggshield-intune'
$transcribing = $false
try {
    New-Item -ItemType Directory -Path $LogDir -Force -ErrorAction Stop | Out-Null
    Start-Transcript -Path (Join-Path $LogDir 'deploy.log') -Append -ErrorAction Stop | Out-Null
    $transcribing = $true
}
catch { Write-Host "WARNING: could not start the transcript: $($_.Exception.Message)" }

Invoke-Deployment @{
    GgToken         = $GgToken
    Instance        = $Instance
    GgshieldVersion = $GgshieldVersion
    RequireLogin    = [bool]$RequireLogin
    AiAgents        = $AiAgents
} | Out-Null
$exitCode = $script:S.ExitCode
if ($transcribing) { Stop-Transcript | Out-Null }
exit $exitCode
