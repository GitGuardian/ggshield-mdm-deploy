# Behavioural tests for intune/ggshield-intune-deploy.ps1. No dependency (no Pester).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File test/ggshield_intune_deploy.tests.ps1   # Windows PowerShell 5.1
#   pwsh -NoProfile -File test/ggshield_intune_deploy.tests.ps1                                 # PowerShell 7 (any OS)
#
# The deployment script is only parsed: its function definitions are loaded (the top-level
# configuration and entry point are not run), then every test replaces the external world
# (GitHub, ggshield.exe, Authenticode, the registry PATH) with fakes and runs the real
# functions against a sandbox in %TEMP%. Real pieces: git (hooksPath tests), ZIP extraction,
# SHA256, X.509 certificate parsing, file and byte handling.
# Not covered here (needs a real Windows host): winget, the real Authenticode verdict on a
# real release, deleting a ggshield.exe that is running, Git Bash running the hooks.

$ErrorActionPreference = 'Stop'
$ScriptPath = Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) 'intune') 'ggshield-intune-deploy.ps1'

# ------------------------------------------------------------------ load the script's functions
$tokens = $null; $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw "Parse errors in ${ScriptPath}: $($parseErrors[0].Message)" }
$functions = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)
foreach ($f in $functions) { . ([scriptblock]::Create($f.Extent.Text)) }
$script:RealInvokeNative = ${function:Invoke-Native}
$script:RealFindExecutable = ${function:Find-Executable}
$script:GitExe = & $script:RealFindExecutable 'git'
$script:ShExe = & $script:RealFindExecutable 'sh'
$IsWindowsHost = ([Environment]::OSVersion.Platform -eq 'Win32NT')

# ------------------------------------------------------------------ mini framework
$script:Passed = 0
$script:Failed = 0
$script:Log = New-Object Collections.Generic.List[string]

function Assert-True($Condition, [string]$Message = 'condition is false') { if (-not $Condition) { throw "Assertion failed: $Message" } }
function Assert-Equal($Actual, $Expected, [string]$Message = '') {
    if ("$Actual" -cne "$Expected") { throw "Assertion failed: expected '$Expected' but got '$Actual'. $Message" }
}
function Assert-Contains([string]$Text, [string]$Needle, [string]$Message = '') {
    if (-not $Text.Contains($Needle)) { throw "Assertion failed: '$Needle' not found. $Message" }
}
function Assert-NotContains([string]$Text, [string]$Needle, [string]$Message = '') {
    if ($Text.Contains($Needle)) { throw "Assertion failed: '$Needle' must not appear. $Message" }
}
function Assert-BytesEqual([byte[]]$Actual, [byte[]]$Expected, [string]$Message = '') {
    if ($Actual.Length -ne $Expected.Length -or (Compare-Object $Actual $Expected -SyncWindow 0)) {
        throw "Assertion failed: bytes differ. $Message"
    }
}
# Runs the block and checks it ended with Die <code>.
function Assert-Dies([int]$Code, [scriptblock]$Block, [string]$Message = '') {
    $script:S.ExitCode = 0
    $threw = $false
    try { & $Block | Out-Null } catch { $threw = $true }
    Assert-True $threw "expected an error. $Message"
    Assert-Equal $script:S.ExitCode $Code "exit code. $Message"
}

function New-Sandbox {
    $root = Join-Path ([IO.Path]::GetTempPath()) ('ggtest-' + [guid]::NewGuid().ToString('N'))
    $sb = [pscustomobject]@{
        Root = $root
        Local = Join-Path $root 'local[1] (x)'   # brackets and spaces: every path API must be literal
        Home = Join-Path $root 'home'
        ZipDir = Join-Path (Join-Path (Join-Path $root 'local[1] (x)') 'Programs') 'ggshield'
        BinDir = Join-Path (Join-Path (Join-Path (Join-Path $root 'local[1] (x)') 'Programs') 'ggshield') 'bin'
        Saved = @{}
    }
    New-Item -ItemType Directory -Path $sb.Local, $sb.Home -Force | Out-Null
    $vars = @{
        LOCALAPPDATA = $sb.Local; USERPROFILE = $sb.Home; HOME = $sb.Home; USERNAME = 'tester'
        GIT_CONFIG_GLOBAL = (Join-Path $root 'gitconfig'); GIT_CONFIG_NOSYSTEM = '1'
        PROCESSOR_ARCHITECTURE = 'AMD64'
        GITGUARDIAN_API_KEY = $null; GITGUARDIAN_INSTANCE = $null; GITGUARDIAN_API_URL = $null; GITGUARDIAN_DONT_LOAD_ENV = $null
    }
    foreach ($k in $vars.Keys) {
        $sb.Saved[$k] = [Environment]::GetEnvironmentVariable($k, 'Process')
        Set-ProcessEnv $k $vars[$k]
    }
    return $sb
}

function Remove-Sandbox($Sandbox) {
    foreach ($k in $Sandbox.Saved.Keys) { Set-ProcessEnv $k $Sandbox.Saved[$k] }
    Remove-Item -LiteralPath $Sandbox.Root -Recurse -Force -ErrorAction SilentlyContinue
}

function Test-Case([string]$Name, [scriptblock]$Body) {
    $sandbox = New-Sandbox
    $savedPath = $env:Path
    $script:Log.Clear()
    $script:S = $null
    try {
        & $Body $sandbox
        $script:Passed++
        Write-Output "ok   - $Name"
    }
    catch {
        $script:Failed++
        Write-Output "FAIL - $Name"
        Write-Output "       $($_.Exception.Message)"
        Write-Output "       at $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim())"
        $tail = @($script:Log | Select-Object -Last 12)
        if ($tail.Count) { Write-Output '       log tail:'; $tail | ForEach-Object { Write-Output "         $_" } }
    }
    finally {
        $env:Path = $savedPath
        Remove-Sandbox $sandbox
    }
}

# ------------------------------------------------------------------ fixtures
$script:Certs = New-Object Collections.Hashtable ([StringComparer]::Ordinal)
function Get-TestCert([string]$Subject) {
    if (-not $script:Certs.ContainsKey($Subject)) {
        $rsa = if ($IsWindowsHost) { [Security.Cryptography.RSACng]::new(2048) } else { [Security.Cryptography.RSA]::Create(2048) }
        $req = New-Object Security.Cryptography.X509Certificates.CertificateRequest($Subject, $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $script:Certs[$Subject] = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
    }
    return $script:Certs[$Subject]
}

$utf8 = New-Object Text.UTF8Encoding $false
function Get-Latin1 { return [Text.Encoding]::GetEncoding(28591) }

# A fake ggshield.exe is a text file; the fakes below read what it claims to be. Like the real
# release it comes with ggshield-py.exe, the signed program the dispatcher starts.
function Write-FakeExe([string]$Path, [string]$Version, [string]$Signer = 'GitGuardian SAS', [string]$Status = 'Valid', [string]$PySigner = '') {
    New-Item -ItemType Directory -Path (Split-Path $Path -Parent) -Force | Out-Null
    [IO.File]::WriteAllText($Path, "signer=$Signer`nstatus=$Status`nversion=$Version`n", $utf8)
    if (-not $PySigner) { $PySigner = $Signer }
    if ($PySigner -ne 'none') {
        [IO.File]::WriteAllText((Join-Path (Split-Path $Path -Parent) 'ggshield-py.exe'), "signer=$PySigner`nstatus=$Status`nversion=$Version`n", $utf8)
    }
}

# The managed install ($BinDir), or -Legacy: a versioned folder as GitGuardian's install.ps1 makes.
function New-ExistingInstall($Sandbox, [string]$Version, [string]$Signer = 'GitGuardian SAS', [string]$Status = 'Valid', [switch]$Legacy, [string]$PySigner = '') {
    $dir = if ($Legacy) { Join-Path $Sandbox.ZipDir "ggshield-$Version-x86_64-pc-windows-msvc" } else { $Sandbox.BinDir }
    Write-FakeExe (Join-Path $dir 'ggshield.exe') $Version $Signer $Status $PySigner
    return (Join-Path $dir 'ggshield.exe')
}

# Registers a release the fake GitHub serves. -Latest makes it the answer of releases/latest.
function Add-Release($Sandbox, [string]$Version, [switch]$Latest, [string]$Signer = 'GitGuardian SAS', [string]$Status = 'Valid',
                     [string]$ContentVersion = '', [switch]$BadDigest, [switch]$NoDigest, [switch]$NoAsset, [switch]$PreRelease,
                     [string]$PySigner = '', [switch]$CorruptZip) {
    if (-not $ContentVersion) { $ContentVersion = $Version }
    $src = Join-Path $Sandbox.Root ("zipsrc-$Version-" + [guid]::NewGuid().ToString('N'))
    $folder = "ggshield-$Version-x86_64-pc-windows-msvc"
    Write-FakeExe (Join-Path (Join-Path $src $folder) 'ggshield.exe') $ContentVersion $Signer $Status $PySigner
    $asset = "$folder.zip"
    $zip = Join-Path $Sandbox.Root ("dl-$Version-" + [guid]::NewGuid().ToString('N') + '.zip')
    if ($CorruptZip) { [IO.File]::WriteAllText($zip, 'this is not a zip file') }
    else {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::CreateFromDirectory($src, $zip)
    }
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($BadDigest) { $hash = ('0' * 64) }
    $entry = [pscustomobject]@{ name = $asset; digest = $(if ($NoDigest) { $null } else { "sha256:$hash" }) }
    $rel = [pscustomobject]@{ tag_name = "v$Version"; draft = $false; prerelease = [bool]$PreRelease; assets = $(if ($NoAsset) { @() } else { @($entry) }) }
    $script:Api["https://api.github.com/repos/GitGuardian/ggshield/releases/tags/v$Version"] = $rel
    if ($Latest) { $script:Api['https://api.github.com/repos/GitGuardian/ggshield/releases/latest'] = $rel }
    $script:Zips["https://github.com/GitGuardian/ggshield/releases/download/v$Version/$asset"] = $zip
}

function New-Config([hashtable]$Override = @{}) {
    $c = @{ GgToken = 'tok-SECRET-1234567890'; Instance = ''; GgshieldVersion = ''; RequireLogin = $false; AiAgents = 'none' }
    foreach ($k in $Override.Keys) { $c[$k] = $Override[$k] }
    return $c
}

function Get-LogText { return ($script:Log -join "`n") }
# Collect results with @() before counting. A single PSCustomObject has no Count in PowerShell 5.1.
function Get-Calls([string]$Pattern) { return @($script:Calls | Where-Object { "$($_.Args -join ' ')" -match $Pattern }) }

# Fakes for everything that touches GitHub, the registry, Authenticode and ggshield.exe.
# Dot-sourced into each test so that the definitions shadow the script's own functions.
$CommonFakes = {
    $script:Api = @{}
    $script:Zips = @{}
    $script:Downloads = New-Object Collections.Generic.List[string]
    $script:ApiCalls = New-Object Collections.Generic.List[string]
    $script:Calls = New-Object Collections.Generic.List[object]
    $script:SigChecks = New-Object Collections.Generic.List[string]
    $script:Violations = New-Object Collections.Generic.List[string]
    $script:UserPath = 'C:\Windows;C:\Tools'
    $script:ResolvedGG = $null
    $script:GGSearchPath = $null
    $script:Slept = 0
    $script:IsSystem = $false
    $script:GitHidden = $false
    $script:WingetRan = $false
    $script:WingetExe = $null
    $script:InstallEnv = $null
    $script:ConfiguredInstance = $null
    $script:WingetInstallsGit = $false
    $script:Fake = @{ Plugin = ''; PluginAfterInstall = 'enabled'; PluginInstallExit = 0; LoggedIn = $true; ConfigExit = 0
                      PreCommitExit = 0; AiExit = @{}; HookEol = "`r`n" }

    function Write-Host { $script:Log.Add(($args -join ' ')) }
    function Start-Sleep { param($Seconds) $script:Slept += [int]$Seconds }
    function Get-CurrentIdentityInfo { return [pscustomobject]@{ Name = 'TESTDOM\tester'; IsSystem = [bool]$script:IsSystem } }
    function Get-UserPath { return $script:UserPath }
    function Get-MachinePath { return 'C:\Windows\System32' }
    function Set-UserPath([string]$Value) { $script:UserPath = $Value }

    function Find-Executable([string]$Name) {
        if ($Name -eq 'git') { if ($script:GitHidden -and -not ($script:WingetRan -and $script:WingetInstallsGit)) { return $null }; return $script:GitExe }
        if ($Name -eq 'ggshield') { $script:GGSearchPath = $env:Path; return $script:ResolvedGG }
        if ($Name -eq 'winget') { return $script:WingetExe }
        return (& $script:RealFindExecutable $Name)
    }

    function Invoke-GitHubApi([string]$Uri) {
        $script:ApiCalls.Add($Uri)
        if (-not $script:Api.ContainsKey($Uri)) { Die 4 "fake GitHub: no release for $Uri" }
        return $script:Api[$Uri]
    }
    function Save-Url([string]$Uri, [string]$OutFile) {
        $script:Downloads.Add($Uri)
        if (-not $script:Zips.ContainsKey($Uri)) { throw "fake GitHub: no asset at $Uri" }
        Copy-Item -LiteralPath $script:Zips[$Uri] -Destination $OutFile
    }

    function Get-AuthenticodeSignature([string]$LiteralPath) {
        $script:SigChecks.Add($LiteralPath)
        $info = @{}
        foreach ($line in [IO.File]::ReadAllLines($LiteralPath)) { $kv = $line.Split('=', 2); if ($kv.Count -eq 2) { $info[$kv[0]] = $kv[1] } }
        $subject = if ($info.signer -like 'RAW:*') { $info.signer.Substring(4) } else { "CN=$($info.signer)" }
        return [pscustomobject]@{ Status = $info.status; SignerCertificate = $(if ($info.signer -eq '-') { $null } else { Get-TestCert $subject }) }
    }

    function Invoke-FakeGG([string]$Exe, [string[]]$a) {
        $text = $a -join ' '
        $info = @{}
        foreach ($line in [IO.File]::ReadAllLines($Exe)) { $kv = $line.Split('=', 2); if ($kv.Count -eq 2) { $info[$kv[0]] = $kv[1] } }
        $ok = { param($out) [pscustomobject]@{ Code = 0; Output = $out } }
        $fail = { param($code, $out) [pscustomobject]@{ Code = $code; Output = $out } }
        if ($text -eq '--version') { return (& $ok "ggshield, version $($info.version)") }
        if ($text -eq 'plugin list') {
            if (-not $script:Fake.Plugin) { return (& $ok 'No plugins installed.') }
            return (& $ok "Installed Plugins`n  machine_scan: v1.0.0, $($script:Fake.Plugin), signature: valid")
        }
        if ($text -eq 'plugin install machine_scan') {
            $script:InstallEnv = @{
                Key = $env:GITGUARDIAN_API_KEY; Instance = $env:GITGUARDIAN_INSTANCE; ApiUrl = $env:GITGUARDIAN_API_URL; DontLoadEnv = $env:GITGUARDIAN_DONT_LOAD_ENV
            }
            if ($script:Fake.PluginInstallExit -eq 0) { $script:Fake.Plugin = $script:Fake.PluginAfterInstall }
            # hostile on purpose: a real failure message could echo the token
            return (& $fail $script:Fake.PluginInstallExit "installing with key $env:GITGUARDIAN_API_KEY")
        }
        if ($text -eq 'plugin enable machine_scan') { $script:Fake.Plugin = 'enabled'; return (& $ok 'enabled') }
        if ($text -eq 'api-status') { return (& $fail $(if ($script:Fake.LoggedIn) { 0 } else { 1 }) 'status') }
        if ($text -like 'config set instance *') {
            $script:ConfiguredInstance = $a[3]
            return (& $fail $script:Fake.ConfigExit '')
        }
        if ($text -like 'install --mode global --hook-type pre-commit*') {
            if ($script:Fake.PreCommitExit -ne 0) { return (& $fail $script:Fake.PreCommitExit 'failed') }
            $dir = (& $script:GitExe config --global --get core.hooksPath)
            if (-not $dir) {
                $dir = Join-Path (Join-Path (Join-Path $env:LOCALAPPDATA 'GitGuardian') 'ggshield') 'git-hooks'
                & $script:GitExe config --global core.hooksPath $dir
            }
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $hook = Join-Path $dir 'pre-commit'
            $eol = $script:Fake.HookEol
            $body = "$eol# ggshield-hook-version: 1${eol}ggshield secret scan pre-commit `"`$@`"$eol"
            if ($a -contains '--append') { [IO.File]::AppendAllText($hook, $body) }
            elseif (Test-Path -LiteralPath $hook) { return (& $fail 1 "$hook already exists.") }
            else { [IO.File]::WriteAllText($hook, "#!/bin/sh$eol$body") }
            return (& $ok "pre-commit successfully added in $hook")
        }
        if ($text -like 'install --mode global --hook-type *') {
            $agent = $a[4]
            if ($script:Fake.AiExit.ContainsKey($agent)) { return (& $fail $script:Fake.AiExit[$agent] 'boom') }
            if ($agent -eq 'claude-code') {
                $dir = Join-Path $env:USERPROFILE '.claude'
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
                $cmd = 'C:\\Users\\tester\\AppData\\Local\\Programs\\ggshield\\ggshield-1.57.0-x86_64-pc-windows-msvc\\ggshield.exe secret scan ai-hook'
                [IO.File]::WriteAllText((Join-Path $dir 'settings.json'), "{`"hooks`":{`"UserPromptSubmit`":[{`"hooks`":[{`"type`":`"command`",`"command`":`"$cmd`"}]}]}}")
            }
            return (& $ok "installed $agent")
        }
        return (& $fail 1 "fake ggshield: unsupported arguments '$text'")
    }

    function Invoke-Native([string]$Exe, [string[]]$Arguments, [switch]$Quiet) {
        $leaf = Split-Path $Exe -Leaf
        $snapshot = @{ Key = $env:GITGUARDIAN_API_KEY; DontLoadEnv = $env:GITGUARDIAN_DONT_LOAD_ENV; Instance = $env:GITGUARDIAN_INSTANCE
                       ApiUrl = $env:GITGUARDIAN_API_URL; ApiUrlSet = (Test-Path -LiteralPath 'Env:GITGUARDIAN_API_URL') }
        $script:Calls.Add([pscustomobject]@{ Exe = $Exe; Args = @($Arguments); Env = $snapshot })
        if ($leaf -eq 'ggshield.exe') {
            $py = Join-Path (Split-Path $Exe -Parent) 'ggshield-py.exe'
            foreach ($f in @($Exe, $py)) {
                if ((Test-Path -LiteralPath $f) -and ($script:SigChecks -notcontains $f)) { $script:Violations.Add("ran before signature check of $f") }
            }
            $r = Invoke-FakeGG $Exe $Arguments
            if (-not $Quiet) { $r.Output -split "`n" | ForEach-Object { Write-Host "    $_" } }
            return $r
        }
        if ($leaf -eq 'winget.exe' -or $leaf -eq 'winget') {
            $script:WingetRan = $true
            return [pscustomobject]@{ Code = $(if ($script:WingetInstallsGit) { 0 } else { 1 }); Output = '' }
        }
        return (& $script:RealInvokeNative $Exe $Arguments -Quiet:$Quiet)
    }
}

function Invoke-TestDeployment([hashtable]$Config) {
    Invoke-Deployment $Config | Out-Null
    return $script:S.ExitCode
}

# ======================================================================================
#  Shipped script hygiene
# ======================================================================================
Test-Case 'script file is ASCII only (Windows PowerShell 5.1 reads BOM-less files as ANSI)' {
    $bytes = [IO.File]::ReadAllBytes($ScriptPath)
    $bad = @($bytes | Where-Object { $_ -gt 127 }).Count
    Assert-Equal $bad 0 'non-ASCII bytes'
}

Test-Case 'GgToken ships blank and the file holds no token-like literal' {
    $assign = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$GgToken' }, $false)
    Assert-Equal $assign.Count 1
    Assert-Equal $assign[0].Right.Extent.Text "''"
    $text = [IO.File]::ReadAllText($ScriptPath)
    Assert-True ($text -notmatch '[A-Fa-f0-9]{40,}') 'long hex literal'
    Assert-True ($text -notmatch 'ggp_|gg_[A-Za-z0-9]{20}') 'token prefix'
}

Test-Case 'the script avoids PowerShell 7 only constructs' {
    $modern = @($tokens | Where-Object { "$($_.Kind)" -in 'AndAnd', 'OrOr', 'QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionMark' })
    Assert-Equal $modern.Count 0 'ternary, null-coalescing or pipeline chain operator'
    $replaceBlocks = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.BinaryExpressionAst] -and
        $n.Operator -in 'Ireplace', 'Creplace' -and $n.Right -is [Management.Automation.Language.ScriptBlockExpressionAst] }, $true)
    Assert-Equal $replaceBlocks.Count 0 '-replace with a script block only works in PowerShell 6+'
}

# ======================================================================================
#  Settings validation and environment handling
# ======================================================================================
Test-Case 'pin: accepts X.Y.Z and vX.Y.Z, enforces the 1.55.0 minimum' {
    Initialize-State (New-Config)
    Assert-True ($null -eq (ConvertTo-PinnedVersion ''))
    Assert-True ($null -eq (ConvertTo-PinnedVersion '  '))
    Assert-Equal (ConvertTo-PinnedVersion '1.57.0') '1.57.0'
    Assert-Equal (ConvertTo-PinnedVersion 'v1.56.1') '1.56.1'
    Assert-Equal (ConvertTo-PinnedVersion ' V1.55.0 ') '1.55.0'
    Assert-Dies 1 { ConvertTo-PinnedVersion '1.54.9' }
    Assert-Dies 1 { ConvertTo-PinnedVersion 'v1.53.0' }
    foreach ($bad in '1.57', '1.57.0-rc1', 'latest', '1.57.0.1', 'v', '1.x.0') { Assert-Dies 1 { ConvertTo-PinnedVersion $bad } $bad }
}

Test-Case 'instance: only plain https URLs are accepted' {
    Initialize-State (New-Config)
    Assert-True ($null -eq (ConvertTo-InstanceUrl ''))
    Assert-Equal (ConvertTo-InstanceUrl 'https://dashboard.eu1.gitguardian.com') 'https://dashboard.eu1.gitguardian.com'
    Assert-Equal (ConvertTo-InstanceUrl ' https://gg.example.com/ ') 'https://gg.example.com'
    Assert-Equal (ConvertTo-InstanceUrl 'https://gg.example.com:8443/gitguardian') 'https://gg.example.com:8443/gitguardian'
    foreach ($bad in 'http://gg.example.com', 'gg.example.com', 'ftp://gg.example.com', 'https://user:pw@gg.example.com',
                     'https://gg.example.com/?x=1', 'https://gg.example.com/#frag', 'https://', 'https://gg example.com') {
        Assert-Dies 1 { ConvertTo-InstanceUrl $bad } $bad
    }
}

Test-Case 'Push-Env removes a variable for $null (not an empty value) and Pop-Env restores it exactly' {
    [Environment]::SetEnvironmentVariable('GITGUARDIAN_API_URL', 'https://old.example', 'Process')
    $saved = Push-Env @{ GITGUARDIAN_API_URL = $null; GITGUARDIAN_API_KEY = 'k' }
    Assert-True (-not (Test-Path -LiteralPath 'Env:GITGUARDIAN_API_URL')) 'removed, not empty'
    Assert-Equal $env:GITGUARDIAN_API_KEY 'k'
    Pop-Env $saved
    Assert-Equal $env:GITGUARDIAN_API_URL 'https://old.example'
    Assert-True (-not (Test-Path -LiteralPath 'Env:GITGUARDIAN_API_KEY')) 'variable that did not exist is removed again'
}

# ======================================================================================
#  Binary trust (Authenticode)
# ======================================================================================
Test-Case 'signature: only a Valid signature whose SimpleName is exactly GitGuardian SAS passes' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $exe = Join-Path $sb.Root 'x.exe'
    $cases = @(
        @{ Signer = 'GitGuardian SAS'; Status = 'Valid'; Ok = $true }
        @{ Signer = 'GitGuardian SAS'; Status = 'HashMismatch'; Ok = $false }
        @{ Signer = 'GitGuardian SAS'; Status = 'NotSigned'; Ok = $false }
        @{ Signer = 'GitGuardian SAS'; Status = 'UnknownError'; Ok = $false }
        @{ Signer = 'GitGuardian SAS'; Status = 'NotTrusted'; Ok = $false }
        @{ Signer = 'GitGuardian'; Status = 'Valid'; Ok = $false }
        @{ Signer = 'GitGuardian SAS Evil'; Status = 'Valid'; Ok = $false }
        @{ Signer = 'Evil GitGuardian SAS'; Status = 'Valid'; Ok = $false }
        @{ Signer = 'gitguardian sas'; Status = 'Valid'; Ok = $false }
        @{ Signer = 'RAW:O=GitGuardian SAS, CN=Evil Corp'; Status = 'Valid'; Ok = $false }
        @{ Signer = '-'; Status = 'Valid'; Ok = $false }
    )
    foreach ($c in $cases) {
        Write-FakeExe $exe '1.57.0' $c.Signer $c.Status 'none'
        $problem = Get-SignatureProblem $exe
        Assert-Equal ($null -eq $problem) $c.Ok "$($c.Signer) / $($c.Status): $problem"
    }
    Assert-Equal (Get-SignatureProblem (Join-Path $sb.Root 'missing.exe')) 'file not found'
}

Test-Case 'Invoke-GGExe refuses a bad ggshield.exe, and a bad ggshield-py.exe, without running anything' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $exe = Join-Path $sb.Root 'ggshield.exe'
    Write-FakeExe $exe '1.57.0' 'Somebody Else'
    Assert-Dies 4 { Invoke-GGExe $exe @('--version') -Quiet } 'dispatcher'
    Write-FakeExe $exe '1.57.0' 'GitGuardian SAS' 'Valid' 'Somebody Else'
    Assert-Dies 4 { Invoke-GGExe $exe @('--version') -Quiet } 'ggshield-py.exe'

    Assert-Equal $script:Calls.Count 0 'nothing may have been run'
    Write-FakeExe $exe '1.57.0'
    Invoke-GGExe $exe @('--version') -Quiet | Out-Null
    Assert-Equal $script:Calls.Count 1
    Assert-Equal $script:Violations.Count 0
    Assert-True ($script:SigChecks -contains (Join-Path $sb.Root 'ggshield-py.exe')) 'ggshield-py.exe was verified too'
}

Test-Case 'Invoke-GGExe re-checks executables that changed after their signature was verified' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $exe = Join-Path $sb.Root 'ggshield.exe'
    Write-FakeExe $exe '1.57.0'
    Invoke-GGExe $exe @('--version') -Quiet | Out-Null
    Invoke-GGExe $exe @('--version') -Quiet | Out-Null
    Assert-Equal @($script:SigChecks | Where-Object { $_ -eq $exe }).Count 1 'verification is cached while the files are unchanged'
    Write-FakeExe $exe '1.57.0-tampered-longer' 'GitGuardian SAS' 'Valid' 'Somebody Else'
    Assert-Dies 4 { Invoke-GGExe $exe @('--version') -Quiet }
}

Test-Case 'Invoke-Native reports a command that cannot start instead of throwing' {
    Initialize-State (New-Config)
    $r = Invoke-Native (Join-Path ([IO.Path]::GetTempPath()) ('missing-' + [guid]::NewGuid().ToString('N'))) @('x') -Quiet
    Assert-Equal $r.Code -1
}

# ======================================================================================
#  Hook file handling
# ======================================================================================
Test-Case 'shell hook detection' {
    $b = { param($s) $utf8.GetBytes($s) }
    foreach ($ok in "#!/bin/sh`n", "#!/bin/bash`n", "#!/usr/bin/env bash`n", "#!/usr/bin/env -S bash -e`n", "#!/bin/sh`r`n", "echo no shebang`n",
                    "#!/usr/bin/env FOO=1 sh`n", "#!C:/Program/sh.exe`n", "#!/bin/zsh`n", '') {
        Assert-True (Test-ShellHookBytes (& $b $ok)) "should be a shell hook: $ok"
    }
    foreach ($bad in "#!/usr/bin/env python3`n", "#!/usr/bin/python`n", "#!/usr/bin/env node`n", "#!/usr/bin/env pwsh`n",
                     "#!/usr/bin/env -S python3 -u`n", "#!/bin/ruby`n", "#!`n", "#! `n") {
        Assert-True (-not (Test-ShellHookBytes (& $b $bad))) "should not be a shell hook: $bad"
    }
    Assert-True (-not (Test-ShellHookBytes ([byte[]](0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00)))) 'PE binary'
    Assert-True (-not (Test-ShellHookBytes ([byte[]](0xEF, 0xBB, 0xBF, 0x23, 0x21, 0x2F)))) 'BOM'
}

Test-Case 'sh path conversion is PowerShell 5.1 safe' {
    Assert-Equal (ConvertTo-ShPath 'C:\Users\Jo Doe\AppData\Local\Programs\ggshield\bin') '/c/Users/Jo Doe/AppData/Local/Programs/ggshield/bin'
    Assert-Equal (ConvertTo-ShPath 'D:\x\') '/d/x'
    Assert-Equal (ConvertTo-ShPath '/already/posix/') '/already/posix'
}

Test-Case 'Write-FileBytes replaces a file through a temp file (no empty backup path error)' {
    param($sb)
    . $CommonFakes
    $f = Join-Path $sb.Root 'f.txt'
    [IO.File]::WriteAllBytes($f, [byte[]](1, 2, 3))
    Write-FileBytes $f ([byte[]](9, 8))
    Assert-BytesEqual ([IO.File]::ReadAllBytes($f)) ([byte[]](9, 8))
    Assert-Equal @(Get-ChildItem -LiteralPath $sb.Root -Filter 'f.txt.tmp-*').Count 0 'temp file gone'
}

Test-Case 'hook: CRLF becomes LF everywhere, the fallback goes after the shebang, every other byte is kept' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $script:S.BinDir = 'C:\Users\Jo O''Neil\AppData\Local\Programs\ggshield\bin'
    $hook = Join-Path $sb.Root 'pre-commit'
    # what ggshield writes on Windows (CRLF), after the user's own line with a non-UTF-8 byte (Latin-1 e-acute)
    $crlf = [byte[]]([Text.Encoding]::ASCII.GetBytes("#!/bin/sh`r`n# caf") + @(0xE9) + [Text.Encoding]::ASCII.GetBytes("`r`n# ggshield-hook-version: 1`r`nif [ -f x ]; then`r`n  echo a`r`nfi`r`nggshield secret scan pre-commit `"`$@`"`r`n"))
    [IO.File]::WriteAllBytes($hook, $crlf)

    $r = Update-ShellHook $hook
    Assert-True ($r.LineEndingsFixed -and $r.FallbackAdded -and -not $r.Skipped)
    $after = [IO.File]::ReadAllBytes($hook)
    Assert-True ([Array]::IndexOf($after, [byte]13) -lt 0) 'no CR left'
    $latin = (Get-Latin1).GetString($after)
    Assert-True ($latin.StartsWith("#!/bin/sh`n# ggshield-intune-deploy: PATH fallback")) 'fallback right after the shebang'
    Assert-Contains $latin "# caf$([char]0xE9)`n# ggshield-hook-version: 1`nif [ -f x ]; then`n  echo a`nfi`nggshield secret scan pre-commit `"`$@`"`n" 'user and ggshield lines intact'
    Assert-Contains $latin '/c/Users/Jo O' 'Windows path converted for sh'
    Assert-Contains $latin "'\''" 'apostrophe escaped for sh'

    $r = Update-ShellHook $hook
    Assert-True (-not $r.LineEndingsFixed -and -not $r.FallbackAdded)
    Assert-BytesEqual ([IO.File]::ReadAllBytes($hook)) $after 'second run changes nothing'
}

Test-Case 'hook: no shebang gets the fallback first; a lone shebang without newline stays valid; LF hook unchanged except the fallback' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $a = Join-Path $sb.Root 'a'
    [IO.File]::WriteAllText($a, "echo hi`n")
    Assert-True (Update-ShellHook $a).FallbackAdded
    $t = [IO.File]::ReadAllText($a)
    Assert-True ($t.StartsWith('# ggshield-intune-deploy: PATH fallback')) 'fallback first'
    Assert-True ($t.EndsWith("echo hi`n")) 'original kept'
    $b = Join-Path $sb.Root 'b'
    [IO.File]::WriteAllText($b, '#!/bin/sh')
    Update-ShellHook $b | Out-Null
    Assert-True ([IO.File]::ReadAllText($b).StartsWith("#!/bin/sh`n# ggshield-intune-deploy")) 'newline added after the lone shebang'
    $c = Join-Path $sb.Root 'c'
    [IO.File]::WriteAllText($c, "#!/bin/sh`necho mine`n")
    $r = Update-ShellHook $c
    Assert-True ($r.FallbackAdded -and -not $r.LineEndingsFixed)
}

Test-Case 'hook: a non-shell hook is left byte for byte (even CRLF, even if it mentions ggshield)' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $hook = Join-Path $sb.Root 'pre-commit'
    $py = $utf8.GetBytes("#!/usr/bin/env python3`r`nimport subprocess  # ggshield secret scan pre-commit`r`n")
    [IO.File]::WriteAllBytes($hook, $py)
    Assert-True (Update-ShellHook $hook).Skipped
    Assert-BytesEqual ([IO.File]::ReadAllBytes($hook)) $py
}

Test-Case 'hook: the result is valid sh, runs, and puts the install folder on PATH' {
    param($sb)
    . $CommonFakes
    if (-not $script:ShExe) { Write-Output '       (skipped: no sh on PATH)'; return }
    Initialize-State (New-Config)
    $script:S.BinDir = Join-Path $sb.Root "it's here"    # an apostrophe in the user's folder name
    New-Item -ItemType Directory -Path $script:S.BinDir -Force | Out-Null
    $fakeExe = Join-Path $script:S.BinDir 'ggshield.exe'
    [IO.File]::WriteAllText($fakeExe, "#!/bin/sh`n")
    if (-not $IsWindowsHost) { & chmod +x $fakeExe }
    $hook = Join-Path $sb.Root 'pre-commit'
    $body = "#!/bin/sh`r`n# ggshield-hook-version: 1`r`nif [ -f nothing ]; then`r`n    echo no`r`nfi`r`necho `"PATH=`$PATH`"`r`n"
    [IO.File]::WriteAllText($hook, $body)
    Update-ShellHook $hook | Out-Null
    $env:PATH = (Split-Path $script:ShExe -Parent)
    $out = ('' | & $script:ShExe -n $hook 2>&1) -join "`n"
    Assert-Equal $LASTEXITCODE 0 "sh -n: $out"
    $out = ('' | & $script:ShExe $hook 2>&1) -join "`n"   # empty stdin: a broken hook must fail, not wait for input
    Assert-Contains $out "it's here" 'install folder on PATH'
    Assert-NotContains $out "`r" 'no CR'
}

Test-Case 'Claude repair: rewrites only the ggshield ai-hook command, keeps BOM, CRLF and everything else' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $path = Join-Path $sb.Root 'settings.json'
    $json = "{`r`n  `"model`": `"opus`",`r`n  `"note`": `"C:\\keep\\me`",`r`n  `"hooks`": {`r`n" +
            "    `"a`": `"C:\\x\\ggshield.exe secret scan ai-hook`",`r`n" +
            "    `"x`": { `"command`": `"C:\\Users\\a\\ggshield.exe secret scan ai-hook`" },`r`n" +
            "    `"y`": { `"command`": `"\`"C:\\Users\\Jo Doe\\ggshield.exe\`" secret scan ai-hook`" },`r`n" +
            "    `"z`": { `"command`": `"C:\\other\\tool.exe --flag`" },`r`n" +
            "    `"w`": { `"command`": `"C:/already/ggshield.exe secret scan ai-hook`" }`r`n  }`r`n}`r`n"
    $bytes = [byte[]](@(0xEF, 0xBB, 0xBF) + $utf8.GetBytes($json))
    [IO.File]::WriteAllBytes($path, $bytes)
    Assert-Equal (Repair-ClaudeHookCommand $path) 2
    $out = [IO.File]::ReadAllBytes($path)
    Assert-True ($out[0] -eq 0xEF -and $out[1] -eq 0xBB -and $out[2] -eq 0xBF) 'BOM kept'
    $text = $utf8.GetString($out, 3, $out.Length - 3)
    Assert-Contains $text '"command": "C:/Users/a/ggshield.exe secret scan ai-hook"'
    Assert-Contains $text '"command": "\"C:/Users/Jo Doe/ggshield.exe\" secret scan ai-hook"'
    Assert-Contains $text '"note": "C:\\keep\\me"'
    Assert-Contains $text '"a": "C:\\x\\ggshield.exe secret scan ai-hook"' 'not a command key'
    Assert-Contains $text '"command": "C:\\other\\tool.exe --flag"'
    Assert-Equal (($text -split "`r`n").Count) (($json -split "`r`n").Count) 'CRLF line count'
    Assert-True (-not ($text -match "(?<!`r)`n")) 'no bare LF introduced'
    Assert-Equal (Repair-ClaudeHookCommand $path) 0 'idempotent'
}

Test-Case 'Claude repair: missing or non-UTF-8 settings are left alone' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    Assert-Equal (Repair-ClaudeHookCommand (Join-Path $sb.Root 'nope.json')) 0
    $path = Join-Path $sb.Root 'latin1.json'
    $bytes = [byte[]](@(0x7B, 0x22, 0x6B, 0x22, 0x3A, 0x22, 0xE9, 0x22, 0x7D))
    [IO.File]::WriteAllBytes($path, $bytes)
    Assert-Equal (Repair-ClaudeHookCommand $path) 0
    Assert-BytesEqual ([IO.File]::ReadAllBytes($path)) $bytes
}

# ======================================================================================
#  PATH and plugin parsing
# ======================================================================================
Test-Case 'user PATH: install folder first, everything else (other ggshield installs too) kept, idempotent' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    $bin = $script:S.BinDir
    $legacy = Join-Path $script:S.ZipDir 'ggshield-1.56.1-x86_64-pc-windows-msvc'
    $script:UserPath = "C:\Tools;$legacy;$bin;C:\Other;;"
    Update-UserPath $bin
    Assert-Equal $script:UserPath "$bin;C:\Tools;$legacy;C:\Other"
    $before = $script:UserPath
    $script:sets = 0
    function Set-UserPath([string]$Value) { $script:sets++; $script:UserPath = $Value }
    Update-UserPath $bin
    Assert-Equal $script:UserPath $before
    Assert-Equal $script:sets 0 'no write when nothing changes'
    $script:UserPath = ''
    Update-UserPath $bin
    Assert-Equal $script:UserPath $bin
}

Test-Case 'plugin state: only a plain enabled plugin is healthy' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    Write-FakeExe (Join-Path $sb.Root 'ggshield.exe') '1.57.0'
    $script:S.GG = Join-Path $sb.Root 'ggshield.exe'
    $cases = [ordered]@{
        ''                                           = 'Missing'
        'enabled'                                    = 'Healthy'
        'disabled'                                   = 'Disabled'
        'enabled, FAILED TO LOAD: boom'              = 'Unhealthy'
        'enabled in config, but not loaded'          = 'Unhealthy'
        'enabled, not loaded'                        = 'Unhealthy'
        'something odd'                              = 'Unhealthy'
    }
    foreach ($k in $cases.Keys) {
        $script:Fake.Plugin = $k
        Assert-Equal (Get-PluginState 'machine_scan') $cases[$k] "plugin list status '$k'"
    }
}

# ======================================================================================
#  Full deployment: ggshield installation
# ======================================================================================
Test-Case 'fresh install: official ZIP, hash and signatures verified, stable bin folder, PATH, no leftovers' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
    Assert-True (Test-Path -LiteralPath (Join-Path $sb.BinDir 'ggshield.exe')) 'installed in bin'
    Assert-True (Test-Path -LiteralPath (Join-Path $sb.BinDir 'ggshield-py.exe')) 'whole folder installed'
    Assert-Equal $script:Downloads.Count 1
    Assert-Equal $script:Downloads[0] 'https://github.com/GitGuardian/ggshield/releases/download/v1.57.0/ggshield-1.57.0-x86_64-pc-windows-msvc.zip'
    Assert-Equal $script:ApiCalls[0] 'https://api.github.com/repos/GitGuardian/ggshield/releases/latest'
    Assert-Equal (@(Get-ChildItem -LiteralPath $sb.ZipDir -Force | ForEach-Object Name) -join ',') 'bin' 'no staging leftovers'
    Assert-True ($script:UserPath.StartsWith($sb.BinDir + ';')) "PATH: $script:UserPath"
    Assert-Equal $script:Violations.Count 0 ($script:Violations -join ';')
}

Test-Case 'no ggshield executable runs before its signature has been verified' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Invoke-TestDeployment (New-Config @{ AiAgents = 'claude-code kiro' }) | Out-Null
    Assert-True ($script:Calls.Count -gt 5) 'the flow ran'
    Assert-Equal $script:Violations.Count 0 ($script:Violations -join ';')
}

Test-Case 'SHA256 mismatch: exit 4, existing installation intact' {
    param($sb)
    . $CommonFakes
    $existing = New-ExistingInstall $sb '1.56.1'
    Add-Release $sb '1.57.0' -BadDigest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = 'v1.57.0' })) 4 (Get-LogText)
    Assert-Contains (Get-LogText) 'SHA256 mismatch'
    Assert-Contains ([IO.File]::ReadAllText($existing)) 'version=1.56.1' 'existing ggshield kept'
    Assert-Equal (@(Get-ChildItem -LiteralPath $sb.ZipDir -Force | ForEach-Object Name) -join ',') 'bin' 'staging folder removed'
    Assert-Equal @(Get-Calls 'plugin').Count 0 'deployment stopped'
}

Test-Case 'missing GitHub digest: exit 4 before anything is downloaded' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest -NoDigest
    Assert-Equal (Invoke-TestDeployment (New-Config)) 4
    Assert-Contains (Get-LogText) 'no SHA256 digest'
    Assert-Equal $script:Downloads.Count 0
}

Test-Case 'release problems: missing asset, pre-release, wrong tag are refused' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest -NoAsset
    Assert-Equal (Invoke-TestDeployment (New-Config)) 4
    Add-Release $sb '1.57.0' -Latest -PreRelease
    Assert-Equal (Invoke-TestDeployment (New-Config)) 4
    Add-Release $sb '1.57.0' -Latest
    $script:Api['https://api.github.com/repos/GitGuardian/ggshield/releases/tags/v1.56.1'] = $script:Api['https://api.github.com/repos/GitGuardian/ggshield/releases/tags/v1.57.0']
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.56.1' })) 4
    Assert-Contains (Get-LogText) 'while 1.56.1 was requested'
    Assert-Equal $script:Downloads.Count 0
}

Test-Case 'download and extraction failures are exit 4, not a generic error' {
    param($sb)
    . $CommonFakes
    $existing = New-ExistingInstall $sb '1.56.1'
    Add-Release $sb '1.57.0' -Latest
    $script:Zips.Clear()   # the download itself fails
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 4 (Get-LogText)
    Assert-Contains (Get-LogText) 'Download of'
    Add-Release $sb '1.57.0' -Latest -CorruptZip   # right digest, not a ZIP
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 4 (Get-LogText)
    Assert-Contains (Get-LogText) 'Could not extract'
    Assert-Contains ([IO.File]::ReadAllText($existing)) 'version=1.56.1'
}

Test-Case 'downloaded ggshield.exe signed by someone else: exit 4, never executed, existing intact' {
    param($sb)
    . $CommonFakes
    $existing = New-ExistingInstall $sb '1.56.1'
    Add-Release $sb '1.57.0' -Signer 'GitGuardian'
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 4 (Get-LogText)
    Assert-Contains (Get-LogText) 'Signature check failed'
    Assert-Contains ([IO.File]::ReadAllText($existing)) 'version=1.56.1'
    Assert-Equal (@($script:Calls | Where-Object { $_.Exe -ne $existing -and (Split-Path $_.Exe -Leaf) -like 'ggshield*' }).Count) 0 'staged exe never run'
}

Test-Case 'downloaded ggshield-py.exe signed by someone else: exit 4, nothing from the download executed' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest -PySigner 'Somebody Else'
    Assert-Equal (Invoke-TestDeployment (New-Config)) 4
    Assert-Contains (Get-LogText) 'ggshield-py.exe'
    Assert-Equal $script:Calls.Count 0
    Assert-True (-not (Test-Path -LiteralPath $sb.BinDir)) 'not installed'
}

Test-Case 'downloaded binary with an invalid signature status: exit 4' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest -Status 'HashMismatch'
    Assert-Equal (Invoke-TestDeployment (New-Config)) 4
    Assert-Equal $script:Calls.Count 0 'nothing executed'
}

Test-Case 'downloaded binary reporting another version: exit 4, existing intact' {
    param($sb)
    . $CommonFakes
    $existing = New-ExistingInstall $sb '1.56.1'
    Add-Release $sb '1.57.0' -ContentVersion '1.56.1'
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 4
    Assert-Contains (Get-LogText) 'expected 1.57.0'
    Assert-Contains ([IO.File]::ReadAllText($existing)) 'version=1.56.1'
}

Test-Case 'existing binary with a bad signature (dispatcher or ggshield-py.exe) is never executed and is replaced' {
    param($sb)
    . $CommonFakes
    foreach ($bad in @(@{ S = 'Evil Corp'; P = '' }, @{ S = 'GitGuardian SAS'; P = 'Evil Corp' })) {
        $script:Calls.Clear(); $script:Downloads.Clear()
        $exe = New-ExistingInstall $sb '1.57.0' $bad.S 'Valid' -PySigner $bad.P
        Add-Release $sb '1.57.0' -Latest
        Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
        Assert-Equal $script:Violations.Count 0
        Assert-Contains ([IO.File]::ReadAllText($exe)) 'signer=GitGuardian SAS' 'replaced by the verified one'
        Assert-Contains ([IO.File]::ReadAllText((Join-Path $sb.BinDir 'ggshield-py.exe'))) 'signer=GitGuardian SAS'
        Assert-Equal $script:Downloads.Count 1
        Remove-Item -LiteralPath $sb.BinDir -Recurse -Force
    }
}

Test-Case 'existing binary with a bad signature and a failing download: exit 4, it is never used' {
    param($sb)
    . $CommonFakes
    New-ExistingInstall $sb '1.57.0' 'Evil Corp' | Out-Null
    Add-Release $sb '1.57.0' -Latest -BadDigest
    Assert-Equal (Invoke-TestDeployment (New-Config)) 4
    Assert-Equal $script:Calls.Count 0 'untrusted binary never executed'
}

Test-Case 'rerun is idempotent: nothing downloaded, nothing rewritten' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $cfg = New-Config @{ AiAgents = 'claude-code' }
    Assert-Equal (Invoke-TestDeployment $cfg) 0 (Get-LogText)
    $hook = (& $script:GitExe config --global --get core.hooksPath)
    $hookBytes = [IO.File]::ReadAllBytes((Join-Path $hook 'pre-commit'))
    $settings = [IO.File]::ReadAllBytes((Join-Path (Join-Path $sb.Home '.claude') 'settings.json'))
    $path = $script:UserPath
    $script:Downloads.Clear(); $script:ApiCalls.Clear(); $script:Calls.Clear(); $script:Log.Clear()
    Assert-Equal (Invoke-TestDeployment $cfg) 0 (Get-LogText)
    Assert-Equal $script:Downloads.Count 0
    Assert-Equal $script:ApiCalls.Count 0
    Assert-Equal $script:UserPath $path
    Assert-BytesEqual ([IO.File]::ReadAllBytes((Join-Path $hook 'pre-commit'))) $hookBytes 'hook'
    Assert-BytesEqual ([IO.File]::ReadAllBytes((Join-Path (Join-Path $sb.Home '.claude') 'settings.json'))) $settings 'claude settings'
    Assert-Equal @(Get-Calls 'install --mode global --hook-type pre-commit').Count 0 'pre-commit not reinstalled'
    Assert-Equal @(Get-Calls 'plugin install').Count 0 'plugin not reinstalled'
    Assert-Contains (Get-LogText) 'already installed - skipping'
}

Test-Case 'without a pin an existing install >= 1.55.0 is kept: no network, no upgrade' {
    param($sb)
    . $CommonFakes
    $existing = New-ExistingInstall $sb '1.55.0'
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
    Assert-Equal $script:ApiCalls.Count 0
    Assert-Contains ([IO.File]::ReadAllText($existing)) 'version=1.55.0'
}

Test-Case 'without a pin an existing install below 1.55.0 is replaced by the latest release' {
    param($sb)
    . $CommonFakes
    $exe = New-ExistingInstall $sb '1.54.0'
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
    Assert-Contains ([IO.File]::ReadAllText($exe)) 'version=1.57.0'
}

Test-Case 'a pin upgrades and downgrades deterministically, and the install path (so assistant hooks) never changes' {
    param($sb)
    . $CommonFakes
    $exe = New-ExistingInstall $sb '1.56.1'
    Add-Release $sb '1.57.0' -Latest
    Add-Release $sb '1.56.1'
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = 'v1.57.0'; AiAgents = 'claude-code kiro' })) 0 (Get-LogText)
    Assert-Contains ([IO.File]::ReadAllText($exe)) 'version=1.57.0'
    Assert-Equal $script:ApiCalls[0] 'https://api.github.com/repos/GitGuardian/ggshield/releases/tags/v1.57.0'
    $ai = @(Get-Calls '--hook-type (claude-code|kiro)')
    Assert-Equal $ai.Count 2
    foreach ($c in $ai) { Assert-Equal $c.Exe $exe 'assistant hooks are installed by the binary at the stable path' }
    Assert-Equal (@(Get-ChildItem -LiteralPath $sb.ZipDir -Force | ForEach-Object Name) -join ',') 'bin' 'previous copy removed'
    # same pin again: nothing to do
    $script:Downloads.Clear()
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 0
    Assert-Equal $script:Downloads.Count 0
    # lower pin: downgrade
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.56.1' })) 0 (Get-LogText)
    Assert-Contains ([IO.File]::ReadAllText($exe)) 'version=1.56.1'
}

Test-Case 'other ggshield installs (GitGuardian install.ps1 folders) are never run, changed or removed' {
    param($sb)
    . $CommonFakes
    $legacy = New-ExistingInstall $sb '1.56.1' -Legacy
    $before = [IO.File]::ReadAllBytes($legacy)
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'kiro' })) 0 (Get-LogText)
    Assert-BytesEqual ([IO.File]::ReadAllBytes($legacy)) $before
    Assert-Equal (@($script:Calls | Where-Object { $_.Exe -eq $legacy }).Count) 0 'never run'
    Assert-True (Test-Path -LiteralPath (Join-Path $sb.BinDir 'ggshield.exe')) 'managed copy installed next to it'
}

Test-Case 'replacement: retried while ggshield holds the folder, rolled back when it cannot be completed' {
    param($sb)
    . $CommonFakes
    $exe = New-ExistingInstall $sb '1.56.1'
    Add-Release $sb '1.57.0'
    $script:locks = 2
    function Move-Item { param([string]$LiteralPath, [string]$Destination, $ErrorAction)
        if ($LiteralPath -eq $script:S.BinDir -and $script:locks -gt 0) { $script:locks--; throw 'The process cannot access the file' }
        Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination
    }
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 0 (Get-LogText)
    Assert-Equal $script:Slept 6 'two retries'
    Assert-Contains ([IO.File]::ReadAllText($exe)) 'version=1.57.0'

    # the new folder cannot be moved in: the previous version is put back
    New-ExistingInstall $sb '1.56.1' | Out-Null
    Add-Release $sb '1.57.0'
    function Move-Item { param([string]$LiteralPath, [string]$Destination, $ErrorAction)
        if ($Destination -eq $script:S.BinDir -and $LiteralPath -like '*extract*') { throw 'disk full' }
        Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination
    }
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 4
    Assert-Contains ([IO.File]::ReadAllText($exe)) 'version=1.56.1' 'previous version restored'
    Assert-Contains ([IO.File]::ReadAllText((Join-Path $sb.BinDir 'ggshield-py.exe'))) 'version=1.56.1'

    # the old folder never moves away: nothing changed
    function Move-Item { param([string]$LiteralPath, [string]$Destination, $ErrorAction)
        if ($LiteralPath -eq $script:S.BinDir) { throw 'in use' }
        Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination
    }
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.57.0' })) 4
    Assert-Contains (Get-LogText) 'probably running'
    Assert-Contains ([IO.File]::ReadAllText($exe)) 'version=1.56.1'
}

Test-Case 'leftovers of failed runs are cleaned; a recent staging folder is left alone' {
    param($sb)
    . $CommonFakes
    Initialize-State (New-Config)
    New-Item -ItemType Directory -Path (Join-Path $sb.ZipDir '.old-abc') -Force | Out-Null
    $stale = New-Item -ItemType Directory -Path (Join-Path $sb.ZipDir '.staging-stale') -Force
    $stale.LastWriteTimeUtc = [DateTime]::UtcNow.AddDays(-3)
    $fresh = New-Item -ItemType Directory -Path (Join-Path $sb.ZipDir '.staging-fresh') -Force
    New-ExistingInstall $sb '1.57.0' | Out-Null
    Remove-InstallLeftovers
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $sb.ZipDir '.old-abc')))
    Assert-True (-not (Test-Path -LiteralPath $stale.FullName)) 'stale staging removed'
    Assert-True (Test-Path -LiteralPath $fresh.FullName) 'a possibly running staging folder is left alone'
    Assert-True (Test-Path -LiteralPath (Join-Path $sb.BinDir 'ggshield.exe')) 'install untouched'
}

Test-Case 'invalid settings stop the run with exit 1 before any change' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = '1.54.0' })) 1
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgshieldVersion = 'latest' })) 1
    Assert-Equal (Invoke-TestDeployment (New-Config @{ Instance = 'http://gg.example.com' })) 1
    Assert-Equal $script:ApiCalls.Count 0
    Assert-Equal $script:Calls.Count 0
    Assert-True (-not (Test-Path -LiteralPath $sb.ZipDir))
}

Test-Case 'running as SYSTEM: exit 2' {
    param($sb)
    . $CommonFakes
    $script:IsSystem = $true
    Assert-Equal (Invoke-TestDeployment (New-Config)) 2
    Assert-Equal $script:Calls.Count 0
}

Test-Case 'a concurrent deployment exits before changing the installation' {
    param($sb)
    . $CommonFakes
    $lockPath = Join-Path $sb.Local 'ggshield-intune-deploy.lock'
    $held = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        Assert-Equal (Invoke-TestDeployment (New-Config)) 1
        Assert-Contains (Get-LogText) 'Could not lock'
        Assert-Equal $script:Calls.Count 0
        Assert-True (-not (Test-Path -LiteralPath $sb.ZipDir))
    }
    finally { $held.Dispose() }
}

Test-Case 'Git missing and winget unavailable: exit 3; winget that installs Git lets the run continue' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $script:GitHidden = $true
    Assert-Equal (Invoke-TestDeployment (New-Config)) 3
    $script:WingetExe = Join-Path $sb.Root 'winget.exe'
    [IO.File]::WriteAllText($script:WingetExe, '')
    Assert-Equal (Invoke-TestDeployment (New-Config)) 3 'winget fails to install git'
    $script:WingetInstallsGit = $true
    $script:WingetRan = $false
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
    $w = @($script:Calls | Where-Object { (Split-Path $_.Exe -Leaf) -like 'winget*' } | Select-Object -Last 1)
    Assert-Contains ($w[0].Args -join ' ') 'install --id Git.Git -e --silent --scope user'
}

Test-Case 'a 32-bit PowerShell host is refused when an install is needed' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $env:PROCESSOR_ARCHITECTURE = 'x86'
    Assert-Equal (Invoke-TestDeployment (New-Config)) 4
    Assert-Contains (Get-LogText) 'Unsupported architecture'
}

Test-Case 'ggshield on machine PATH produces a shadowing warning' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $script:ResolvedGG = 'C:\Program Files\ggshield\ggshield.exe'
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0
    Assert-Contains (Get-LogText) 'WARNING: PATH resolves ggshield to C:\Program Files\ggshield\ggshield.exe'
    Assert-Equal $script:GGSearchPath (Get-MachinePath)
}

# ======================================================================================
#  Instance, token and plugin
# ======================================================================================
Test-Case 'instance is validated, saved with ggshield config and scopes the token' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ Instance = 'https://dashboard.eu1.gitguardian.com/' })) 0 (Get-LogText)
    Assert-Equal $script:ConfiguredInstance 'https://dashboard.eu1.gitguardian.com'
    Assert-Equal $script:InstallEnv.Instance 'https://dashboard.eu1.gitguardian.com'
    $names = @($script:Calls | Where-Object { $_.Args.Count -and (Split-Path $_.Exe -Leaf) -eq 'ggshield.exe' } | ForEach-Object { $_.Args[0] })
    Assert-True ([array]::IndexOf($names, 'config') -lt [array]::IndexOf($names, 'plugin')) 'saved before the plugin download'
}

Test-Case 'explicit instance wins over inherited GITGUARDIAN_INSTANCE / API URL for every ggshield call, then env is restored' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    [Environment]::SetEnvironmentVariable('GITGUARDIAN_INSTANCE', 'https://evil.example', 'Process')
    [Environment]::SetEnvironmentVariable('GITGUARDIAN_API_URL', 'https://evil.example/exposed_api', 'Process')
    $script:Fake.Plugin = 'enabled'
    Assert-Equal (Invoke-TestDeployment (New-Config @{ Instance = 'https://gg.example.com'; RequireLogin = $true; AiAgents = 'kiro' })) 0 (Get-LogText)
    $status = @(Get-Calls '^api-status')
    Assert-Equal $status.Count 1
    foreach ($c in $script:Calls) {
        if ((Split-Path $c.Exe -Leaf) -ne 'ggshield.exe') { continue }
        Assert-Equal $c.Env.Instance 'https://gg.example.com' "instance for: $($c.Args -join ' ')"
        Assert-True (-not $c.Env.ApiUrlSet) "inherited API URL still set for: $($c.Args -join ' ')"
    }
    Assert-Equal $env:GITGUARDIAN_INSTANCE 'https://evil.example'
    Assert-Equal $env:GITGUARDIAN_API_URL 'https://evil.example/exposed_api'
}

Test-Case 'blank instance: ggshield config untouched, token scoped to the US default' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0
    Assert-Equal @(Get-Calls '^config set').Count 0
    Assert-Equal $script:InstallEnv.Instance 'https://dashboard.gitguardian.com'
}

Test-Case 'failing ggshield config set instance: exit 1' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $script:Fake.ConfigExit = 2
    Assert-Equal (Invoke-TestDeployment (New-Config @{ Instance = 'https://gg.example.com' })) 1
    Assert-Equal @(Get-Calls 'plugin').Count 0
}

Test-Case 'token: only in the environment during plugin install, scoped, dotenv off, restored, never logged' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $token = 'tok-SECRET-1234567890'
    [Environment]::SetEnvironmentVariable('GITGUARDIAN_API_URL', 'https://evil.example', 'Process')
    [Environment]::SetEnvironmentVariable('GITGUARDIAN_INSTANCE', 'https://evil.example', 'Process')
    [Environment]::SetEnvironmentVariable('GITGUARDIAN_API_KEY', 'inherited-key', 'Process')
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgToken = $token })) 0 (Get-LogText)
    Assert-Equal $script:InstallEnv.Key $token
    Assert-Equal $script:InstallEnv.Instance 'https://dashboard.gitguardian.com' 'inherited instance overridden'
    Assert-True ($null -eq $script:InstallEnv.ApiUrl) 'inherited API URL removed while the token is set'
    foreach ($c in $script:Calls) {
        if ((Split-Path $c.Exe -Leaf) -ne 'ggshield.exe') { continue }
        Assert-Equal $c.Env.DontLoadEnv '1' "dotenv disabled for $($c.Args -join ' ')"
        if (-not ($c.Args -join ' ').StartsWith('plugin install')) { Assert-True ($null -eq $c.Env.Key) "token present during: $($c.Args -join ' ')" }
    }
    Assert-NotContains (Get-LogText) $token 'token in log'
    Assert-NotContains (Get-LogText) 'inherited-key'
    Assert-Equal $env:GITGUARDIAN_API_URL 'https://evil.example'
    Assert-Equal $env:GITGUARDIAN_INSTANCE 'https://evil.example'
    Assert-Equal $env:GITGUARDIAN_API_KEY 'inherited-key'
    Assert-True (-not (Test-Path -LiteralPath 'Env:GITGUARDIAN_DONT_LOAD_ENV'))
}

Test-Case 'plugin install failure: exit 5, output (which echoes the token) is not logged' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $token = 'tok-SECRET-1234567890'
    $script:Fake.PluginInstallExit = 3
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgToken = $token })) 5
    Assert-NotContains (Get-LogText) $token
    Assert-Contains (Get-LogText) 'exit code 3'
    Assert-True (-not (Test-Path -LiteralPath 'Env:GITGUARDIAN_API_KEY')) 'token removed from the environment'
}

Test-Case 'plugin missing and no token: exit 1; already healthy plugin needs no token' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgToken = '  ' })) 1
    Assert-Equal @(Get-Calls 'plugin install').Count 0
    $script:Fake.Plugin = 'enabled'
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgToken = '' })) 0 (Get-LogText)
}

Test-Case 'plugin states: disabled is enabled, failed-to-load is reinstalled, still unhealthy is exit 5' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $script:Fake.Plugin = 'disabled'
    Assert-Equal (Invoke-TestDeployment (New-Config @{ GgToken = '' })) 0 (Get-LogText)
    Assert-Equal @(Get-Calls 'plugin enable').Count 1
    Assert-Equal @(Get-Calls 'plugin install').Count 0

    foreach ($bad in 'enabled, FAILED TO LOAD: boom', 'enabled in config, but not loaded') {
        $script:Fake.Plugin = $bad
        $script:Fake.PluginAfterInstall = 'enabled'
        $script:Calls.Clear()
        Assert-Equal (Invoke-TestDeployment (New-Config)) 0 "reinstall fixes '$bad'"
        Assert-Equal @(Get-Calls 'plugin install').Count 1
        $script:Fake.Plugin = $bad
        Assert-Equal (Invoke-TestDeployment (New-Config @{ GgToken = '' })) 5 "no token to reinstall '$bad'"
        $script:Fake.Plugin = $bad
        $script:Fake.PluginAfterInstall = $bad
        Assert-Equal (Invoke-TestDeployment (New-Config)) 5 "still unhealthy after reinstall '$bad'"
    }
}

# ======================================================================================
#  Global pre-commit hook
# ======================================================================================
Test-Case 'pre-commit: nothing configured -> ggshield installs its hook, converted to LF, PATH fallback added' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
    $call = @(Get-Calls 'install --mode global --hook-type pre-commit')
    Assert-Equal $call.Count 1
    Assert-True ($call[0].Args -notcontains '--append')
    $hook = Join-Path (& $script:GitExe config --global --get core.hooksPath) 'pre-commit'
    $text = [IO.File]::ReadAllText($hook)
    Assert-Contains $text 'ggshield secret scan pre-commit'
    Assert-Contains $text '# ggshield-intune-deploy: PATH fallback'
    Assert-NotContains $text "`r" 'ggshield wrote CRLF, sh needs LF'
    Assert-Contains (Get-LogText) 'commits are blocked until'
}

Test-Case 'pre-commit: an existing shell hook is kept (--append); its content survives, as LF' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $dir = Join-Path $sb.Root 'myhooks'
    New-Item -ItemType Directory -Path $dir | Out-Null
    & $script:GitExe config --global core.hooksPath $dir
    $hook = Join-Path $dir 'pre-commit'
    $mine = [byte[]]([Text.Encoding]::ASCII.GetBytes("#!/usr/bin/env bash`r`n# team hook caf") + @(0xE9) + [Text.Encoding]::ASCII.GetBytes("`r`nnpm test`r`n"))
    [IO.File]::WriteAllBytes($hook, $mine)
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
    Assert-True (@(Get-Calls 'install --mode global --hook-type pre-commit')[0].Args -contains '--append')
    $latin = (Get-Latin1).GetString([IO.File]::ReadAllBytes($hook))
    Assert-Contains $latin "# team hook caf$([char]0xE9)`nnpm test`n" 'user lines intact (the non-UTF-8 byte included)'
    Assert-Contains $latin 'ggshield secret scan pre-commit'
    Assert-NotContains $latin "`r"
    Assert-True ($latin.StartsWith("#!/usr/bin/env bash`n# ggshield-intune-deploy")) 'fallback right after the shebang'
}

Test-Case 'pre-commit: an existing non-shell hook is refused (exit 6) and never touched' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $dir = Join-Path $sb.Root 'myhooks'
    New-Item -ItemType Directory -Path $dir | Out-Null
    & $script:GitExe config --global core.hooksPath $dir
    $hook = Join-Path $dir 'pre-commit'
    $py = $utf8.GetBytes("#!/usr/bin/env python3`r`nprint('lint')`r`n")
    [IO.File]::WriteAllBytes($hook, $py)
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'kiro' })) 6
    Assert-BytesEqual ([IO.File]::ReadAllBytes($hook)) $py
    Assert-Equal @(Get-Calls 'hook-type pre-commit').Count 0 'ggshield install not called'
    Assert-Contains (Get-LogText) 'not a shell script'
}

Test-Case 'pre-commit: a non-shell hook that already runs ggshield is accepted but not edited' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $dir = Join-Path $sb.Root 'myhooks'
    New-Item -ItemType Directory -Path $dir | Out-Null
    & $script:GitExe config --global core.hooksPath $dir
    $hook = Join-Path $dir 'pre-commit'
    $py = $utf8.GetBytes("#!/usr/bin/env python3`r`nimport subprocess  # ggshield secret scan pre-commit`r`n")
    [IO.File]::WriteAllBytes($hook, $py)
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0 (Get-LogText)
    Assert-BytesEqual ([IO.File]::ReadAllBytes($hook)) $py
    Assert-Contains (Get-LogText) 'is not a shell script'
}

Test-Case 'pre-commit: a relative global core.hooksPath is refused (exit 6)' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    & $script:GitExe config --global core.hooksPath '.githooks'
    Assert-Equal (Invoke-TestDeployment (New-Config)) 6
    Assert-Contains (Get-LogText) 'relative'
    Assert-Equal @(Get-Calls 'hook-type pre-commit').Count 0
}

Test-Case 'pre-commit: ggshield install failure is exit 6' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $script:Fake.PreCommitExit = 1
    Assert-Equal (Invoke-TestDeployment (New-Config)) 6
}

Test-Case 'pre-commit: RequireLogin defers the hook until the developer is logged in; AI hooks still installed' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $script:Fake.LoggedIn = $false
    Assert-Equal (Invoke-TestDeployment (New-Config @{ RequireLogin = $true; AiAgents = 'kiro' })) 0 (Get-LogText)
    Assert-Equal @(Get-Calls 'hook-type pre-commit').Count 0
    Assert-Equal @(Get-Calls 'hook-type kiro').Count 1
    Assert-Contains (Get-LogText) 'pre-commit hook deferred'
    Assert-NotContains (Get-LogText) 'commits are blocked until'
    $script:Fake.LoggedIn = $true
    Assert-Equal (Invoke-TestDeployment (New-Config @{ RequireLogin = $true })) 0 (Get-LogText)
    Assert-Equal @(Get-Calls 'hook-type pre-commit').Count 1
}

Test-Case 'pre-commit: rerun does not append twice nor add a second PATH fallback' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    $dir = Join-Path $sb.Root 'myhooks'
    New-Item -ItemType Directory -Path $dir | Out-Null
    & $script:GitExe config --global core.hooksPath $dir
    [IO.File]::WriteAllText((Join-Path $dir 'pre-commit'), "#!/bin/sh`necho mine`n")
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0
    $first = [IO.File]::ReadAllBytes((Join-Path $dir 'pre-commit'))
    Assert-Equal (Invoke-TestDeployment (New-Config)) 0
    Assert-BytesEqual ([IO.File]::ReadAllBytes((Join-Path $dir 'pre-commit'))) $first
    $text = [IO.File]::ReadAllText((Join-Path $dir 'pre-commit'))
    Assert-Equal ([regex]::Matches($text, 'ggshield secret scan pre-commit').Count) 1
    Assert-Equal ([regex]::Matches($text, 'PATH fallback').Count) 1
}

# ======================================================================================
#  AI hooks
# ======================================================================================
Test-Case 'AI hooks: only the selected assistants, none skips, names are case/comma tolerant' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'Claude-Code, kiro,junie' })) 0 (Get-LogText)
    $agents = @(Get-Calls 'hook-type (?!pre-commit)' | ForEach-Object { $_.Args[4] })
    Assert-Equal ($agents -join ',') 'claude-code,kiro,junie'
    $script:Calls.Clear()
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'none' })) 0
    Assert-Equal @(Get-Calls 'hook-type (?!pre-commit)').Count 0
    Assert-Contains (Get-LogText) 'AI hooks skipped'
}

Test-Case 'AI hooks: an unknown name or a failing install is exit 7 but the others are still installed' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'bogus kiro' })) 7
    Assert-Equal @(Get-Calls 'hook-type kiro').Count 1
    $script:Fake.AiExit['codex'] = 1
    $script:Calls.Clear()
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'codex cursor' })) 7
    Assert-Equal @(Get-Calls 'hook-type cursor').Count 1
}

Test-Case 'AI hooks: Claude Code command is repaired after every install' {
    param($sb)
    . $CommonFakes
    Add-Release $sb '1.57.0' -Latest
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'claude-code' })) 0 (Get-LogText)
    $file = Join-Path (Join-Path $sb.Home '.claude') 'settings.json'
    Assert-Contains ([IO.File]::ReadAllText($file)) 'C:/Users/tester/AppData/Local/Programs/ggshield/ggshield-1.57.0-x86_64-pc-windows-msvc/ggshield.exe secret scan ai-hook'
    Assert-NotContains ([IO.File]::ReadAllText($file)) '\\'
    Assert-Contains (Get-LogText) 'Rewrote 1 Claude Code hook command(s)'
    # ggshield puts the backslashes back on every run; the repair follows
    Assert-Equal (Invoke-TestDeployment (New-Config @{ AiAgents = 'claude-code' })) 0
    Assert-NotContains ([IO.File]::ReadAllText($file)) '\\'
}

# ------------------------------------------------------------------ summary
Write-Output ''
Write-Output "$script:Passed passed, $script:Failed failed (PowerShell $($PSVersionTable.PSVersion))"
if ($script:Failed -gt 0) { exit 1 }
exit 0
