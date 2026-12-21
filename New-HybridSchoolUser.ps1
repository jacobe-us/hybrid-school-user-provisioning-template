<#
.SYNOPSIS
    Creates a staff or student account in on-premises Active Directory and
    Google Workspace, places it in the matching OUs and required groups, and
    enables it only after both directories verify.

.DESCRIPTION
    Modes (choose one):
      (no switch)        Menu: 1 = Test (dry run), 2 = Live.
      -Create            Live mode without the menu. Still requires typing CREATE.
      -CheckMappings     Read-only. Checks every configured AD OU, AD group and
                         Google OU, and confirms GAM's "not found" answers.
      -VerifyUser        Read-only. Audits an existing account in both directories.
      -ResumeUser        Continues an unfinished live run from its journal.
      -AbandonJournal    Releases a journal after you have resolved it by hand.
                         Never changes or deletes any account.

    Test-only option for live runs:
      -SimulateFailureAfter <point>   Stops the run on purpose after the named
                         point so -ResumeUser can be tested. Allowed only for a
                         Staff account in the AD role, Google OU and username
                         prefix set in $Config.SimulationTest. Optional groups
                         are skipped.

    Live run order:
      1. Reserve the username in a local journal.
      2. AD: create disabled -> set password -> add groups -> verify.
      3. Google: create suspended (random password) -> verify.
      4. Verify both -> mark activation started -> enable AD -> unsuspend
         Google -> verify both -> Complete.

    Every step reads the real directory state before acting, so -ResumeUser is
    safe to run after any failure. Nothing is ever deleted automatically, and a
    failed step never disables or suspends an account that already verified.

    Google sign-in is federated to Microsoft for every Google OU, so the Google
    password is random, generated inside GAM, and never displayed or logged.

.NOTES
    Version : 2.3-review
    Requires: Windows PowerShell 5.1 console (not ISE or VS Code)
              RSAT ActiveDirectory module
              GAM7 (tested: 7.48.26), authorized for this tenant
    State   : %LOCALAPPDATA%\HybridProvisioning  (Journals\ and Logs\, per Windows user)

    Exit codes:
      0  Success, or verification passed.
      1  Stopped with an error, or a check/verification failed.
      2  -VerifyUser passed with differences (an approved alternative Google OU,
         or a Google name that differs from AD).

    Known limitations:
      - The lock and journals are per Windows user. Two admins on different
        Windows accounts are not prevented from overlapping.
      - Journals and logs rely on the default %LOCALAPPDATA% permissions
        (the user, SYSTEM and local Administrators).
      - If AD accepts a new password but the change-at-logon setting then
        fails, -ResumeUser sets the password again. The account is still
        disabled and unused at that point, so this is harmless.
      - Accounts found during recovery without a recorded ID are only
        adopted after the operator confirms them.
      - Google sign-in relies on Microsoft SSO for every Google OU. The random
        Google password is never shown and cannot be retrieved.
      - Simulated-failure test accounts are real accounts in the Provisioning Test OU
        and receive its required groups (including Provisioning Test Group), so they are not
        isolated from production resources. Delete them after testing.
      - -VerifyUser cannot know whether an approved alternative Google OU was
        intended; it reports it as a difference (exit 2), not a failure.
      - The pwdLastSet (change password at logon) check runs only before
        activation starts, because the user may change the password after.
      - Every Google lookup requires true/false 'suspended' and
        'changePasswordAtNextLogin' values. If a record lacks them, the run
        stops (including during username availability checks).
      - A GAM error does not prove a write failed. The script reports the last
        state it confirmed, and -ResumeUser re-reads both directories.

    Changes in 2.3 (targeted corrections; feature freeze):
      - Google lookups require Boolean 'suspended' and 'changePasswordAtNextLogin'.
      - Before activation: AD username, given name, surname and the
        change-password-at-logon setting (pwdLastSet) must match the plan.
      - -SimulateFailureAfter limited to Staff, the Provisioning Test role, the Test
        Accounts Google OU and usernames starting with 'zzdemo'; optional groups skipped.
      - Error messages after a failed write describe the last confirmed state.
        Google create is re-checked three times even after a GAM error.
      - -VerifyUser separates an approved alternative Google OU (difference)
        from an OU outside policy (failure).
      - Journal format unchanged (version 22).

    Changes in 2.2 (from 2.1, after runtime testing and ChatGPT review):
      - Activation verifies AD and Google before changing either, and records
        an 'Activating' stage so a partial activation can be told apart from
        an account someone else activated.
      - Google accounts must still be suspended, and must not require a
        password change, before activation starts.
      - AD account must still be disabled and in the planned OU before the
        password is set or groups are added.
      - Adopting an existing account during recovery needs operator confirmation.
      - -VerifyUser reports PASS / PASS WITH DIFFERENCES / FAIL, shows AD as
        ACTIVE or DISABLED, and sets the exit code. -CheckMappings sets exit 1 on failure.
      - -ResumeUser archives a journal left at 'Complete'.
      - -AbandonJournal refuses when either directory cannot be read.
      - Manual username entry when no username can be generated from the name.
      - The log records runs that end early (Ctrl+C or closed window).
      - Added -SimulateFailureAfter for recovery testing on test-OU accounts.

    Changes in 2.1 (from 2.0-review):
      - Google password: GAM 'password random' replaces the generated, displayed
        and stdin-piped password (Google sign-in is Microsoft SSO).
      - GAM output is decoded as UTF-8, so accented names verify correctly.
      - GAM "not found" detection is calibrated each run against a made-up
        address instead of matching hard-coded message text.
      - Create failures reconcile by sAMAccountName / primary email, so
        -ResumeUser works after errors. Added -AbandonJournal.
      - No automatic disable/suspend after a failure; -ResumeUser finishes.
      - Test/Live menu and [MODE] banner restored.
      - Errors are logged with their reason (no passwords ever reach the log).
      - All environment-specific settings are in the $Config block.

.EXAMPLE
    & ".\New-HybridSchoolUser.ps1"
    Shows the Test/Live menu.
.EXAMPLE
    & ".\New-HybridSchoolUser.ps1" -CheckMappings
.EXAMPLE
    & ".\New-HybridSchoolUser.ps1" -VerifyUser alearner -ExpectedStaffOU "Provisioning Test"
.EXAMPLE
    & ".\New-HybridSchoolUser.ps1" -VerifyUser blearner -ExpectedGrade 3
.EXAMPLE
    & ".\New-HybridSchoolUser.ps1" -ResumeUser alearner
.EXAMPLE
    & ".\New-HybridSchoolUser.ps1" -AbandonJournal alearner
.EXAMPLE
    & ".\New-HybridSchoolUser.ps1" -Create -SimulateFailureAfter ADGroupsVerified
    Recovery test: stops after AD groups verify; then run -ResumeUser.
#>

param(
    [switch]$Create,
    [switch]$CheckMappings,
    [string]$VerifyUser,
    [string]$ExpectedStaffOU,
    [ValidateRange(-1, 8)][int]$ExpectedGrade = -1,
    [ValidatePattern('^[a-zA-Z0-9]{1,20}$')][string]$ResumeUser,
    [ValidatePattern('^[a-zA-Z0-9]{1,20}$')][string]$AbandonJournal,
    [ValidateSet('ADCreated', 'ADPasswordSet', 'ADGroupsVerified', 'GoogleCreated', 'Activating', 'ADEnabled')]
    [string]$SimulateFailureAfter
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '2.3-review'
$JournalVersion = 22

# ================================================================
# CONFIGURATION - every environment-specific value lives here
# ================================================================
$configPath = Join-Path $PSScriptRoot 'School.local.psd1'
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw 'Copy School.example.psd1 to School.local.psd1 and configure it before running.'
}
$Config = Import-PowerShellDataFile -LiteralPath $configPath
foreach ($key in @('ADDomain', 'UpnSuffix', 'GoogleDomain', 'GoogleCustomerId')) {
    if ([string]::IsNullOrWhiteSpace($Config[$key]) -or $Config[$key] -match '(?i)\.example$|^REPLACE_') {
        throw "Set '$key' to your environment value in School.local.psd1."
    }
}

# ================================================================
# STARTUP CHECKS, STATE FOLDERS AND MODE SELECTION
# ================================================================
Write-Host "[START] New-HybridSchoolUser.ps1 - version $ScriptVersion" -ForegroundColor Cyan

if ($Host.Name -ne 'ConsoleHost') {
    throw 'Run this script in the Windows PowerShell console, not ISE or VS Code.'
}

$modeSwitches = @($Create.IsPresent, $CheckMappings.IsPresent, [bool]$VerifyUser, [bool]$ResumeUser, [bool]$AbandonJournal) -eq $true
if ($modeSwitches.Count -gt 1) {
    throw 'Choose only one mode: -Create, -CheckMappings, -VerifyUser, -ResumeUser or -AbandonJournal.'
}
if (-not $VerifyUser -and ($ExpectedStaffOU -or $ExpectedGrade -ne -1)) {
    throw '-ExpectedStaffOU and -ExpectedGrade can only be used with -VerifyUser.'
}
if ($ExpectedStaffOU -and $ExpectedGrade -ne -1) {
    throw 'Choose one expected location: -ExpectedStaffOU or -ExpectedGrade.'
}

$script:StateRoot  = Join-Path $env:LOCALAPPDATA $Config.StateFolderName
$script:JournalDir = Join-Path $script:StateRoot 'Journals'
$script:LogDir     = Join-Path $script:StateRoot 'Logs'
foreach ($folder in @($script:JournalDir, (Join-Path $script:JournalDir 'Completed'), (Join-Path $script:JournalDir 'Abandoned'), $script:LogDir)) {
    New-Item -Path $folder -ItemType Directory -Force | Out-Null
}
$script:LogPath = Join-Path $script:LogDir ('Hybrid-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

# Ordinary runs show the Test/Live menu. Explicit -Create or -Create:$false skips it.
$isPlainRun = -not ($CheckMappings -or $VerifyUser -or $ResumeUser -or $AbandonJournal)
if ($isPlainRun -and -not $PSBoundParameters.ContainsKey('Create')) {
    Write-Host "`n=== SELECT EXECUTION MODE ===" -ForegroundColor Cyan
    Write-Host '1. Test mode (dry run - no directory changes)'
    Write-Host '2. Live mode (create in AD and Google Workspace)'
    do {
        $modeChoice = (Read-Host 'Select mode (1 or 2)').Trim()
    } until ($modeChoice -in @('1', '2'))
    $Create = [switch]($modeChoice -eq '2')
}
$script:IsLive = $isPlainRun -and $Create.IsPresent
if ($SimulateFailureAfter -and -not $script:IsLive) {
    throw '-SimulateFailureAfter only works with a live new-account run.'
}

$modeLabel = 'TEST - DRY RUN, NO DIRECTORY CHANGES'
if ($script:IsLive)  { $modeLabel = 'LIVE - CREATES ACCOUNTS' }
if ($CheckMappings)  { $modeLabel = 'CHECK MAPPINGS (READ ONLY)' }
if ($VerifyUser)     { $modeLabel = 'VERIFY USER (READ ONLY)' }
if ($ResumeUser)     { $modeLabel = 'RESUME UNFINISHED RUN' }
if ($AbandonJournal) { $modeLabel = 'ABANDON JOURNAL (NO DIRECTORY CHANGES)' }
if ($SimulateFailureAfter) { $modeLabel += " + SIMULATED FAILURE AFTER $SimulateFailureAfter" }
Write-Host "[MODE] $modeLabel" -ForegroundColor Yellow

# ================================================================
# GENERAL HELPERS
# ================================================================

# Writes to the run log and the console. Never pass passwords or raw GAM create output.
function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
    $color = switch ($Level) { 'WARN' { 'Yellow' } 'ERROR' { 'Red' } default { 'Gray' } }
    Write-Host $line -ForegroundColor $color
}

function Read-YesNo {
    param([Parameter(Mandatory)][string]$Prompt)
    do { $answer = (Read-Host "$Prompt [Y/N]").Trim() } until ($answer -match '^[YyNn]$')
    return ($answer -match '^[Yy]$')
}

function Read-NonEmptySecret {
    param([Parameter(Mandatory)][string]$Prompt)
    while ($true) {
        $secret = Read-Host $Prompt -AsSecureString
        if ($secret.Length -gt 0) { return $secret }
        $secret.Dispose()
        Write-Host 'Password cannot be blank.' -ForegroundColor Yellow
    }
}

# Reads a first or last name. Double quotes are refused because Windows
# PowerShell 5.1 passes them to native programs (GAM) incorrectly.
function Read-PersonName {
    param([Parameter(Mandatory)][string]$Prompt)
    while ($true) {
        $value = ((Read-Host $Prompt) -replace '\s+', ' ').Trim()
        if (-not $value) { continue }
        if ($value.Length -gt 64) {
            Write-Host 'Use 64 characters or fewer.' -ForegroundColor Yellow
            continue
        }
        if ($value -match '["\p{C}]') {
            Write-Host 'Double quotes and control characters are not allowed.' -ForegroundColor Yellow
            continue
        }
        return $value
    }
}

# Case-sensitive comparison after Unicode normalization (é as one or two code points).
function Test-SameText {
    param([string]$A, [string]$B)
    return ([string]$A).Trim().Normalize([Text.NormalizationForm]::FormC) -ceq ([string]$B).Trim().Normalize([Text.NormalizationForm]::FormC)
}

function Get-LastLines {
    param([string]$Text, [int]$Count = 3)
    return ((([string]$Text) -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -Last $Count) -join ' | '
}

function ConvertTo-UtcTime {
    param([Parameter(Mandatory)]$Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    return [DateTime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}

function Select-MenuItem {
    param(
        [Parameter(Mandatory)][array]$Items,
        [Parameter(Mandatory)][string]$Title
    )
    if ($Items.Count -eq 0) { throw "No choices available for $Title." }

    Write-Host "`n=== $Title ===" -ForegroundColor Cyan
    for ($i = 0; $i -lt $Items.Count; $i++) {
        Write-Host ('{0,2}. {1}' -f ($i + 1), $Items[$i].Name)
    }
    do {
        $number = 0
        $valid = [int]::TryParse((Read-Host 'Enter selection number'), [ref]$number) -and
            $number -ge 1 -and $number -le $Items.Count
        if (-not $valid) { Write-Host 'Invalid selection. Try again.' -ForegroundColor Yellow }
    } until ($valid)
    return $Items[$number - 1]
}

# ================================================================
# GAM HELPERS
# ================================================================

# Runs GAM and returns exit code, stdout and stderr. Output is decoded as UTF-8
# so accented names read back correctly. stderr is captured separately because
# GAM writes progress there even on success.
function Invoke-Gam {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $previousEncoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $ErrorActionPreference = 'Continue'   # function scope only; native stderr must not stop the script
        $raw = @(& $script:GamPath @Arguments 2>&1)
        $exitCode = $LASTEXITCODE
    }
    finally {
        [Console]::OutputEncoding = $previousEncoding
    }
    $stdout = @($raw | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { [string]$_ }) -join "`n"
    $stderr = @($raw | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() }) -join "`n"
    return [pscustomobject]@{ ExitCode = $exitCode; Output = $stdout; Diagnostic = $stderr }
}

# True only when GAM clearly says "this does not exist": the exit code matches
# the one calibrated for a made-up address, the text says not found, and there is
# no sign of an auth, quota or network problem. The address itself is removed
# before scanning so a username like 'alearner403' cannot look like an HTTP 403.
function Test-GamNotFound {
    param($Result, [string]$Identity, [int]$ExpectedCode)
    if ($Result.ExitCode -eq 0 -or $Result.ExitCode -ne $ExpectedCode) { return $false }
    $text = [regex]::Replace(($Result.Output + "`n" + $Result.Diagnostic), [regex]::Escape($Identity), '<address>', 'IgnoreCase')
    if ($text -match '(?i)\b(401|403|429|500|502|503|504)\b|quota|rate ?limit|unauthori[sz]ed|forbidden|timed? ?out|connection') {
        return $false
    }
    return ($text -match '(?i)does not exist|not ?found|\b404\b')
}

# Looks up a made-up address once per run to learn how this GAM build reports
# "not found". If the answer is not clearly "not found", the script stops.
function Initialize-GamNotFoundCodes {
    $probe = 'zz-provision-probe-{0}@{1}' -f [guid]::NewGuid().ToString('N').Substring(0, 10), $Config.GoogleDomain
    $userProbe  = Invoke-Gam @('info', 'user', $probe, 'quick', 'formatjson')
    $groupProbe = Invoke-Gam @('info', 'group', $probe, 'nousers')

    if ($userProbe.ExitCode -eq 0 -or -not (Test-GamNotFound $userProbe $probe $userProbe.ExitCode)) {
        throw "GAM did not report a made-up user as 'not found' (exit $($userProbe.ExitCode)): $(Get-LastLines $userProbe.Diagnostic). Check GAM before continuing."
    }
    if ($groupProbe.ExitCode -eq 0 -or -not (Test-GamNotFound $groupProbe $probe $groupProbe.ExitCode)) {
        throw "GAM did not report a made-up group as 'not found' (exit $($groupProbe.ExitCode)): $(Get-LastLines $groupProbe.Diagnostic). Check GAM before continuing."
    }
    $script:GamUserMissingCode  = $userProbe.ExitCode
    $script:GamGroupMissingCode = $groupProbe.ExitCode
}

# Returns the Google user for an address (aliases resolve to their owner),
# $null if it clearly does not exist, or throws if the answer is unclear.
function Get-GoogleUser {
    param([Parameter(Mandatory)][string]$Email)
    $result = Invoke-Gam @('info', 'user', $Email, 'quick', 'formatjson')
    if ($result.ExitCode -ne 0) {
        if (Test-GamNotFound $result $Email $script:GamUserMissingCode) { return $null }
        throw "Google user lookup for $Email was inconclusive (GAM exit $($result.ExitCode)): $(Get-LastLines $result.Diagnostic)"
    }
    try { $user = $result.Output | ConvertFrom-Json }
    catch { throw "GAM returned unreadable JSON for $Email." }
    if (-not $user.id -or -not $user.primaryEmail) { throw "GAM returned an incomplete user record for $Email." }
    # Verification relies on these two being real true/false values; a missing
    # or non-Boolean value must stop the run rather than pass silently.
    foreach ($field in @('suspended', 'changePasswordAtNextLogin')) {
        if (@($user.PSObject.Properties.Name) -notcontains $field -or $user.$field -isnot [bool]) {
            throw "GAM's record for $Email has no true/false '$field' value, so the account cannot be verified safely."
        }
    }
    return $user
}

# Polls briefly after a write, because Google reads can lag a few seconds.
function Wait-GoogleUser {
    param([Parameter(Mandatory)][string]$Email, [int]$Attempts = 3)
    for ($i = 1; $i -le $Attempts; $i++) {
        $user = Get-GoogleUser $Email
        if ($null -ne $user) { return $user }
        if ($i -lt $Attempts) { Start-Sleep -Seconds 5 }
    }
    return $null
}

# True if the address belongs to a Google user, user alias, group or group alias.
function Test-GoogleAddressInUse {
    param([Parameter(Mandatory)][string]$Email)
    if ($null -ne (Get-GoogleUser $Email)) { return $true }
    $result = Invoke-Gam @('info', 'group', $Email, 'nousers')
    if ($result.ExitCode -eq 0) { return $true }
    if (Test-GamNotFound $result $Email $script:GamGroupMissingCode) { return $false }
    throw "Could not confirm whether $Email is a Google group (GAM exit $($result.ExitCode)): $(Get-LastLines $result.Diagnostic)"
}

# Confirms GAM is authorized for the expected Google customer and domain.
function Assert-Tenant {
    $result = Invoke-Gam @('info', 'domain')
    if ($result.ExitCode -ne 0) {
        throw "GAM could not read the Google domain (exit $($result.ExitCode)): $(Get-LastLines $result.Diagnostic)"
    }
    $customer = [regex]::Match($result.Output, '(?im)^\s*Customer ID:\s*(\S+)').Groups[1].Value
    $primary  = [regex]::Match($result.Output, '(?im)^\s*Primary Domain:\s*(\S+)').Groups[1].Value
    if ($customer -ne $Config.GoogleCustomerId -or $primary -ine $Config.GoogleDomain) {
        throw "GAM is connected to customer '$customer' / domain '$primary'; expected '$($Config.GoogleCustomerId)' / '$($Config.GoogleDomain)'."
    }
}

function Assert-GoogleOU {
    param([Parameter(Mandatory)][string]$Path)
    $result = Invoke-Gam @('info', 'org', $Path, 'nousers')
    if ($result.ExitCode -ne 0) {
        throw "Google OU '$Path' could not be read (GAM exit $($result.ExitCode)): $(Get-LastLines $result.Diagnostic)"
    }
}

# ================================================================
# ACTIVE DIRECTORY HELPERS
# ================================================================

# Builds one list of every staff role and student grade from $Config, so all
# OU paths, groups and Google OUs come from a single place.
function Initialize-RoleCatalog {
    $script:BaseOU      = "OU=$($Config.ADUsersOU),$script:DomainDN"
    $script:StudentRoot = "OU=$($Config.ADStudentsOU),$script:BaseOU"
    $script:Roles = @(
        foreach ($name in ($Config.StaffRoles.Keys | Sort-Object)) {
            [pscustomobject]@{
                Type = 'Staff'; Name = $name; Grade = $null
                ADOU = "OU=$name,$script:BaseOU"
                GroupNames = @($Config.StaffRoles[$name])
                GoogleOU = "$($Config.GoogleStaffRoot)/$name"
            }
        }
        foreach ($grade in $Config.StudentGrades) {
            [pscustomobject]@{
                Type = 'Student'; Name = $grade.Label; Grade = $grade.Grade
                ADOU = "OU=$($grade.GradeOU),OU=$($grade.SchoolOU),$script:StudentRoot"
                GroupNames = @($grade.Group)
                GoogleOU = $grade.GoogleOU
            }
        }
    )
}

function Get-GoogleOUChoices {
    param([Parameter(Mandatory)][ValidateSet('Staff', 'Student')][string]$Type)
    $paths = @($script:Roles | Where-Object { $_.Type -eq $Type } | ForEach-Object { $_.GoogleOU })
    if ($Type -eq 'Staff') { $paths += @($Config.ExtraStaffGoogleOUs) }
    return @($paths | Select-Object -Unique)
}

function Get-RoleByADOU {
    param([Parameter(Mandatory)][string]$DistinguishedName)
    $found = @($script:Roles | Where-Object { $_.ADOU -ieq $DistinguishedName })
    if ($found.Count -eq 1) { return $found[0] }
    return $null
}

function Test-ApprovedGroup {
    param([Parameter(Mandatory)]$Group)
    if ($Group.GroupCategory -eq 'Security') { return $true }
    return ($Group.GroupCategory -eq 'Distribution' -and
        @($Config.ApprovedDistributionGroupDNs) -icontains $Group.DistinguishedName)
}

# Resolves a configured group name to exactly one approved AD group.
function Resolve-RequiredGroup {
    param([Parameter(Mandatory)][string]$GroupName)
    $safe = $GroupName.Replace("'", "''")
    $found = @(Get-ADGroup -Server $script:Server -Filter "Name -eq '$safe' -or SamAccountName -eq '$safe'" -ErrorAction Stop |
        Sort-Object DistinguishedName -Unique)
    if ($found.Count -ne 1) {
        throw "Expected exactly one AD group named '$GroupName'; found $($found.Count)."
    }
    if (-not (Test-ApprovedGroup $found[0])) {
        throw "AD group '$GroupName' is a $($found[0].GroupCategory) group and is not on the approved list."
    }
    return $found[0]
}

# Parent DN, handling escaped commas in the account's own name.
function Get-ParentDN {
    param([Parameter(Mandatory)][string]$DistinguishedName)
    for ($i = 0; $i -lt $DistinguishedName.Length; $i++) {
        if ($DistinguishedName[$i] -ne ',') { continue }
        $slashes = 0
        for ($j = $i - 1; $j -ge 0 -and $DistinguishedName[$j] -eq '\'; $j--) { $slashes++ }
        if ($slashes % 2 -eq 0) { return $DistinguishedName.Substring($i + 1) }
    }
    throw "Cannot determine parent OU from DN: $DistinguishedName"
}

function Get-ADUserBySam {
    param([Parameter(Mandatory)][string]$Username)
    $found = @(Get-ADUser -Server $script:Server -LDAPFilter "(sAMAccountName=$Username)" `
        -Properties Enabled, UserPrincipalName, whenCreated, MemberOf -ErrorAction Stop)
    if ($found.Count -gt 1) { throw "More than one AD user has sAMAccountName '$Username'." }
    if ($found.Count -eq 0) { return $null }
    return $found[0]
}

# Re-reads the account from the same DC and prints a PASS/FAIL report.
function Test-AccountProvisioning {
    param(
        [Parameter(Mandatory)]$Identity,
        [Parameter(Mandatory)][string]$ExpectedOU,
        [Parameter(Mandatory)][AllowEmptyCollection()][array]$RequiredGroups,
        [string]$ExpectedUPN,
        [Nullable[bool]]$ExpectedEnabled = $null
    )
    $account = Get-ADUser -Identity $Identity -Server $script:Server -Properties MemberOf, Enabled, UserPrincipalName -ErrorAction Stop
    $actualOU = Get-ParentDN $account.DistinguishedName
    $ouOK = $actualOU -ieq $ExpectedOU
    $missing = @()

    Write-Host "`n=== AD VERIFICATION: $($account.SamAccountName) ===" -ForegroundColor Cyan
    Write-Host "OU:       $(if ($ouOK) { 'PASS' } else { "FAIL (actual: $actualOU)" })" -ForegroundColor $(if ($ouOK) { 'Green' } else { 'Red' })
    foreach ($group in $RequiredGroups) {
        if (@($account.MemberOf) -contains $group.DistinguishedName) {
            Write-Host "Group:    PASS $($group.Name)" -ForegroundColor Green
        }
        else {
            Write-Host "Group:    FAIL missing $($group.Name)" -ForegroundColor Red
            $missing += $group.Name
        }
    }
    $upnOK = $true
    if ($ExpectedUPN) {
        $upnOK = $account.UserPrincipalName -ieq $ExpectedUPN
        Write-Host "UPN:      $(if ($upnOK) { 'PASS' } else { 'FAIL' }) ($($account.UserPrincipalName))" -ForegroundColor $(if ($upnOK) { 'Green' } else { 'Red' })
    }
    $enabledOK = $true
    if ($null -ne $ExpectedEnabled) {
        $enabledOK = $account.Enabled -eq [bool]$ExpectedEnabled
        Write-Host "Enabled:  $(if ($enabledOK) { 'PASS' } else { 'FAIL' }) (actual: $($account.Enabled))" -ForegroundColor $(if ($enabledOK) { 'Green' } else { 'Red' })
    }
    else {
        Write-Host "Enabled:  $($account.Enabled) (informational)"
    }
    $passed = $ouOK -and $missing.Count -eq 0 -and $upnOK -and $enabledOK
    Write-Host "RESULT:   $(if ($passed) { 'PASSED' } else { 'FAILED' })" -ForegroundColor $(if ($passed) { 'Green' } else { 'Red' })
    return [pscustomobject]@{ Passed = $passed; Enabled = $account.Enabled; MissingGroups = $missing }
}

# CN must be unique inside the OU even when the username is unique. Max 64 chars.
function Get-UniqueCN {
    param([Parameter(Mandatory)]$State)
    $display = "$($State.First) $($State.Last)"
    $cn = $display.Substring(0, [Math]::Min(64, $display.Length))
    $safe = $cn.Replace("'", "''")
    if (@(Get-ADObject -Server $script:Server -SearchBase $State.ADOU -SearchScope OneLevel -Filter "Name -eq '$safe'" -ErrorAction Stop).Count) {
        $suffix = " ($($State.Username))"
        $cn = $display.Substring(0, [Math]::Min(64 - $suffix.Length, $display.Length)) + $suffix
        $safe = $cn.Replace("'", "''")
        if (@(Get-ADObject -Server $script:Server -SearchBase $State.ADOU -SearchScope OneLevel -Filter "Name -eq '$safe'" -ErrorAction Stop).Count) {
            throw "An object named '$cn' already exists in $($State.ADOU)."
        }
    }
    return $cn
}

# ================================================================
# USERNAMES
# ================================================================

function ConvertTo-UsernamePart {
    param([Parameter(Mandatory)][string]$Text)
    $normalized = $Text.Normalize([Text.NormalizationForm]::FormD)
    $letters = foreach ($character in $normalized.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($character) -ne [Globalization.UnicodeCategory]::NonSpacingMark) {
            $character
        }
    }
    return ((-join $letters) -replace '[^A-Za-z]', '').ToLowerInvariant()
}

# Free means: no AD object with this sAMAccountName, no AD UPN/mail/proxy using
# the address, no unfinished local journal, and no Google user, alias or group.
function Test-UsernameAvailable {
    param([Parameter(Mandatory)][string]$Username)
    if ($Username -notmatch '^[a-zA-Z0-9]{1,20}$') { return $false }
    $upn   = "$Username@$($Config.UpnSuffix)"
    $email = "$Username@$($Config.GoogleDomain)"

    if (@(Get-ADObject -Server $script:Server -LDAPFilter "(sAMAccountName=$Username)" -ErrorAction Stop).Count) { return $false }
    if (@(Get-ADObject -Server $script:Server -LDAPFilter "(|(userPrincipalName=$upn)(mail=$email)(proxyAddresses=smtp:$email))" -ErrorAction Stop).Count) { return $false }
    if (Test-Path -LiteralPath (Get-JournalPath $Username)) { return $false }
    if (Test-GoogleAddressInUse $email) { return $false }
    return $true
}

# alearner, avlearner, avalearner, ... then avalearner2, avalearner3, ...
# Returns $null when the name has no Latin letters, so the operator types one.
function Get-RecommendedUsername {
    param([Parameter(Mandatory)][string]$First, [Parameter(Mandatory)][string]$Last)
    $firstPart = ConvertTo-UsernamePart $First
    $lastPart  = ConvertTo-UsernamePart $Last
    if (-not $firstPart -or -not $lastPart) { return $null }
    for ($i = 1; $i -le $firstPart.Length; $i++) {
        $candidate = $firstPart.Substring(0, $i) + $lastPart
        if ($candidate.Length -gt 20) { continue }
        if (Test-UsernameAvailable $candidate) { return $candidate }
    }
    $base = $firstPart + $lastPart
    for ($n = 2; $n -le 9999; $n++) {
        $suffix = [string]$n
        $candidate = $base.Substring(0, [Math]::Min($base.Length, 20 - $suffix.Length)) + $suffix
        if (Test-UsernameAvailable $candidate) { return $candidate }
    }
    throw 'Could not find an available username.'
}

# ================================================================
# MENUS
# ================================================================

function Read-AccountType {
    Write-Host "`n=== ACCOUNT TYPE ===" -ForegroundColor Cyan
    Write-Host '1. Staff'
    Write-Host '2. Student'
    while ($true) {
        $value = (Read-Host 'Choose 1/2 or Staff/Student').Trim().ToLowerInvariant()
        if ($value -in @('1', 'staff'))   { return 'Staff' }
        if ($value -in @('2', 'student')) { return 'Student' }
        Write-Host 'Please enter 1, 2, Staff or Student.' -ForegroundColor Yellow
    }
}

# Offers only configured roles whose AD OU actually exists. Students choose by
# real grade number (0 = Kindergarten), not by list position.
function Select-Role {
    param([Parameter(Mandatory)][ValidateSet('Staff', 'Student')][string]$Type)
    $existing = @(Get-ADOrganizationalUnit -Server $script:Server -SearchBase $script:BaseOU -SearchScope Subtree -Filter * -ErrorAction Stop |
        ForEach-Object { $_.DistinguishedName })
    $options = @()
    foreach ($role in @($script:Roles | Where-Object { $_.Type -eq $Type })) {
        if ($existing -icontains $role.ADOU) { $options += $role }
        else { Write-Warning "Configured AD OU not found, not offered: $($role.ADOU)" }
    }
    if ($options.Count -eq 0) { throw "No configured $Type OUs exist in AD." }

    if ($Type -eq 'Staff') {
        return Select-MenuItem -Items @($options | Sort-Object Name) -Title 'STAFF ROLE'
    }

    Write-Host "`n=== STUDENT GRADE (K-8) ===" -ForegroundColor Cyan
    foreach ($option in $options) { Write-Host ('{0}. {1}' -f $option.Grade, $option.Name) }
    while ($true) {
        $grade = -1
        if ([int]::TryParse((Read-Host 'Enter grade number (0 = Kindergarten)'), [ref]$grade)) {
            $hit = @($options | Where-Object { $_.Grade -eq $grade })
            if ($hit.Count -eq 1) { return $hit[0] }
        }
        Write-Host 'Invalid or unavailable grade. Choose a listed number.' -ForegroundColor Yellow
    }
}

# The Google OU follows from the AD role; the override menu is for exceptions.
function Select-GoogleOU {
    param([Parameter(Mandatory)]$Role)
    Write-Host "`nAD OU:                 $($Role.ADOU)"
    Write-Host "Recommended Google OU: $($Role.GoogleOU)" -ForegroundColor Cyan
    if (Read-YesNo 'Use the recommended Google OU?') { return $Role.GoogleOU }
    $items = @(Get-GoogleOUChoices $Role.Type | ForEach-Object { [pscustomobject]@{ Name = $_ } })
    $chosen = (Select-MenuItem -Items $items -Title 'GOOGLE OU OVERRIDE').Name
    Write-Log "Google OU override chosen: $chosen (recommended was $($Role.GoogleOU))." 'WARN'
    return $chosen
}

# ================================================================
# JOURNAL (per-username recovery record; never contains passwords)
# ================================================================

$script:StageOrder = @('Planned', 'ADCreated', 'ADPasswordSet', 'ADGroupsVerified', 'GoogleCreated', 'Activating', 'Complete')

function Get-JournalPath {
    param([Parameter(Mandatory)][string]$Username)
    if ($Username -notmatch '^[a-zA-Z0-9]{1,20}$') { throw "Invalid username for journal: $Username" }
    return Join-Path $script:JournalDir ('{0}.json' -f $Username.ToLowerInvariant())
}

function Read-Journal {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

# CreateNew fails if a journal already exists, so a username cannot be reserved twice.
function New-Journal {
    param([Parameter(Mandatory)]$State)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($State | ConvertTo-Json -Depth 5))
    $stream = [IO.File]::Open((Get-JournalPath $State.Username), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    Write-Log "Journal created for $($State.Username) (stage $($State.Stage))."
}

# Write to a temp file, then swap it in, so a crash cannot leave half a journal.
function Save-Journal {
    param([Parameter(Mandatory)]$State)
    $path = Get-JournalPath $State.Username
    $temp = "$path.tmp"
    [IO.File]::WriteAllText($temp, ($State | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::Replace($temp, $path, [NullString]::Value)
}

function Set-Stage {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Stage)
    $State.Stage = $Stage
    Save-Journal $State
    Write-Log "Stage: $($State.Username) -> $Stage"
    Invoke-SimulatedFailure $Stage
}

# Test-only: stops the run after the point named by -SimulateFailureAfter.
function Invoke-SimulatedFailure {
    param([Parameter(Mandatory)][string]$Point)
    if ($SimulateFailureAfter -and $SimulateFailureAfter -eq $Point) {
        throw "SIMULATED FAILURE after '$Point' (-SimulateFailureAfter test option). Run -ResumeUser to test recovery."
    }
}

function Test-StageBefore {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Stage)
    $current = [array]::IndexOf($script:StageOrder, [string]$State.Stage)
    $target = [array]::IndexOf($script:StageOrder, $Stage)
    if ($current -lt 0 -or $target -lt 0) { throw 'Cannot compare unknown provisioning stages.' }
    return $current -lt $target
}

function Move-Journal {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][ValidateSet('Completed', 'Abandoned')][string]$To)
    $destination = Join-Path (Join-Path $script:JournalDir $To) ('{0}-{1}.json' -f $State.Username, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Move-Item -LiteralPath (Get-JournalPath $State.Username) -Destination $destination
    Write-Log "Journal for $($State.Username) moved to $To."
}

function Get-ActiveJournals {
    foreach ($file in @(Get-ChildItem -LiteralPath $script:JournalDir -Filter '*.json' -File)) {
        try {
            [pscustomobject]@{ Path = $file.FullName; State = (Read-Journal $file.FullName) }
        }
        catch {
            Write-Log "Unreadable journal (still reserves its username): $($file.Name)" 'WARN'
            [pscustomobject]@{ Path = $file.FullName; State = $null }
        }
    }
}

function Open-ProvisioningLock {
    $path = Join-Path $script:JournalDir 'provision.lock'
    try {
        return [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }
    catch {
        throw 'Another live, resume or abandon run is open for this Windows user. Finish or close it first.'
    }
}

# Re-checks everything the plan depends on. Used before the first write and on resume.
function Assert-Plan {
    param([Parameter(Mandatory)]$State)
    $role = Get-RoleByADOU $State.ADOU
    if ($null -eq $role) { throw "AD OU '$($State.ADOU)' is no longer a configured role." }
    if ((Get-GoogleOUChoices $role.Type) -notcontains $State.GoogleOU) {
        throw "Google OU '$($State.GoogleOU)' is not an approved $($role.Type) OU."
    }
    if ($State.UPN -ine "$($State.Username)@$($Config.UpnSuffix)" -or
        $State.GoogleEmail -ine "$($State.Username)@$($Config.GoogleDomain)") {
        throw 'Journal UPN or Google address does not match the current configuration.'
    }
    Get-ADOrganizationalUnit -Identity $State.ADOU -Server $script:Server -ErrorAction Stop | Out-Null
    Assert-GoogleOU $State.GoogleOU

    $groups = @()
    foreach ($dn in @($State.GroupDNs)) {
        $group = Get-ADGroup -Identity $dn -Server $script:Server -ErrorAction Stop
        if (-not (Test-ApprovedGroup $group)) { throw "AD group is no longer approved: $dn" }
        $groups += $group
    }
    foreach ($name in $role.GroupNames) {
        $required = Resolve-RequiredGroup $name
        if (@($State.GroupDNs) -notcontains $required.DistinguishedName) {
            throw "Required group '$name' is missing from this plan."
        }
    }
    return $groups
}

# ================================================================
# PROVISIONING STEPS (each one checks real state first, so resume is safe)
# ================================================================

# Asks the operator before adopting an account this run did not record creating.
function Confirm-Adoption {
    param([Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string[]]$Details)
    Write-Host "`n=== CONFIRM EXISTING $Directory ACCOUNT ===" -ForegroundColor Yellow
    Write-Host "An existing $Directory account matches this journal, but its ID was never recorded."
    foreach ($line in $Details) { Write-Host "  $line" }
    if (-not (Read-YesNo 'Is this the account the interrupted run created?')) {
        throw "Operator did not confirm the existing $Directory account. Review it by hand, then use -AbandonJournal if appropriate."
    }
    Write-Log "Operator confirmed adopting the existing $Directory account." 'WARN'
}

# An AD account found by sAMAccountName is accepted as ours only if it matches
# everything this journal planned, is disabled, and was created after the
# journal. If this run did not just create it, the operator must also confirm.
function Confirm-OwnADAccount {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$User, [switch]$AskOperator)
    $problems = @()
    if ((Get-ParentDN $User.DistinguishedName) -ine $State.ADOU) { $problems += 'different OU' }
    if ($User.UserPrincipalName -ine $State.UPN) { $problems += 'different UPN' }
    if (-not (Test-SameText $User.GivenName $State.First) -or -not (Test-SameText $User.Surname $State.Last)) { $problems += 'different name' }
    if ($User.Enabled) { $problems += 'account is enabled' }
    if ((ConvertTo-UtcTime $User.whenCreated) -lt (ConvertTo-UtcTime $State.CreatedUtc).AddMinutes(-5)) { $problems += 'created before this journal' }
    if ($problems.Count) {
        throw "AD account '$($State.Username)' exists but does not match this journal ($($problems -join '; ')). Review AD by hand, then use -AbandonJournal $($State.Username) if appropriate."
    }
    if ($AskOperator) {
        Confirm-Adoption 'AD' @("DN:      $($User.DistinguishedName)", "Created: $($User.whenCreated)", "GUID:    $($User.ObjectGUID)")
    }
    $State.ADGuid = [string]$User.ObjectGUID
}

# Before any AD write after creation: same account, same OU, still disabled.
function Assert-ADStillStaged {
    param([Parameter(Mandatory)]$State)
    $user = Get-ADUser -Identity ([guid]$State.ADGuid) -Server $script:Server -Properties Enabled, UserPrincipalName -ErrorAction Stop
    if ($user.SamAccountName -ine $State.Username -or $user.UserPrincipalName -ine $State.UPN -or
        (Get-ParentDN $user.DistinguishedName) -ine $State.ADOU) {
        throw "AD account $($State.ADGuid) no longer matches this journal (username, UPN or OU changed). Review AD by hand."
    }
    if ($user.Enabled) {
        throw "AD account '$($State.Username)' is enabled before activation started. Someone changed it; review AD by hand."
    }
}

# Last AD check before activation starts: planned username and names, and the
# planned change-password-at-logon setting (pwdLastSet = 0 means "must change").
# Only run before activation, because after it the user may change the password.
function Assert-ADReadyForActivation {
    param([Parameter(Mandatory)]$State)
    $user = Get-ADUser -Identity ([guid]$State.ADGuid) -Server $script:Server -Properties pwdLastSet -ErrorAction Stop
    $problems = @()
    if ($user.SamAccountName -ine $State.Username) { $problems += "username is $($user.SamAccountName)" }
    if (-not (Test-SameText $user.GivenName $State.First) -or -not (Test-SameText $user.Surname $State.Last)) {
        $problems += "name is '$($user.GivenName) $($user.Surname)'"
    }
    $mustChange = ([int64]$user.pwdLastSet -eq 0)
    if ($mustChange -ne [bool]$State.ADChangeAtLogon) {
        $problems += "change password at logon is $mustChange, planned $([bool]$State.ADChangeAtLogon)"
    }
    if ($problems.Count) {
        throw "AD account '$($State.Username)' does not match the plan ($($problems -join '; ')). Nothing was activated. Review AD by hand."
    }
}

function Step-ADAccount {
    param([Parameter(Mandatory)]$State)
    $user = Get-ADUserBySam $State.Username

    if ($State.ADGuid) {
        if ($null -eq $user -or [string]$user.ObjectGUID -ne $State.ADGuid) {
            throw "The AD account recorded in this journal (GUID $($State.ADGuid)) is no longer at sAMAccountName '$($State.Username)'. Review AD by hand."
        }
        return
    }

    $createdNow = $false
    if ($null -eq $user) {
        $cn = Get-UniqueCN $State
        Write-Log "Creating disabled AD account $($State.Username) in $($State.ADOU)."
        try {
            New-ADUser -Server $script:Server -Name $cn -GivenName $State.First -Surname $State.Last `
                -DisplayName "$($State.First) $($State.Last)" -SamAccountName $State.Username `
                -UserPrincipalName $State.UPN -Path $State.ADOU -Enabled $false -ErrorAction Stop
            $createdNow = $true
        }
        catch {
            $reason = $_.Exception.Message
            if ($null -eq (Get-ADUserBySam $State.Username)) {
                throw "AD returned an error and no account named '$($State.Username)' was found on $script:Server afterwards: $reason Fix the cause, then run -ResumeUser $($State.Username); it checks again before creating anything."
            }
            Write-Log "AD reported an error but the account exists; checking it: $reason" 'WARN'
        }
        $user = Get-ADUserBySam $State.Username
        if ($null -eq $user) { throw 'AD reported success but the account cannot be read back. Run -ResumeUser in a minute.' }
    }
    else {
        Write-Log "Found an AD account for $($State.Username) from an earlier attempt; checking it matches this journal." 'WARN'
    }

    Confirm-OwnADAccount $State $user -AskOperator:(-not $createdNow)
    Set-Stage $State 'ADCreated'
}

# Allows three tries in one run, so a password that fails policy can be retyped.
function Step-ADPassword {
    param([Parameter(Mandatory)]$State)
    Assert-ADStillStaged $State
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        if ($null -eq $script:ADSecret) { $script:ADSecret = Read-NonEmptySecret 'AD initial password' }
        try {
            Set-ADAccountPassword -Server $script:Server -Identity ([guid]$State.ADGuid) -Reset -NewPassword $script:ADSecret -ErrorAction Stop
            break
        }
        catch {
            $script:ADSecret.Dispose()
            $script:ADSecret = $null
            Write-Log "AD rejected the password: $($_.Exception.Message)" 'WARN'
            if ($attempt -eq 3) {
                throw "AD rejected the password three times. The account is still disabled. Run -ResumeUser $($State.Username) to try again."
            }
        }
    }
    Set-ADUser -Server $script:Server -Identity ([guid]$State.ADGuid) -ChangePasswordAtLogon ([bool]$State.ADChangeAtLogon) -ErrorAction Stop
    Set-Stage $State 'ADPasswordSet'
}

function Step-ADGroups {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][AllowEmptyCollection()][array]$Groups)
    Assert-ADStillStaged $State
    $user =Get-ADUser -Server $script:Server -Identity ([guid]$State.ADGuid) -Properties MemberOf -ErrorAction Stop
    foreach ($group in $Groups) {
        if (@($user.MemberOf) -notcontains $group.DistinguishedName) {
            Add-ADGroupMember -Server $script:Server -Identity $group.DistinguishedName -Members $user.DistinguishedName -ErrorAction Stop
            Write-Log "Added to AD group: $($group.Name)"
        }
    }
    $check = Test-AccountProvisioning -Identity ([guid]$State.ADGuid) -ExpectedOU $State.ADOU `
        -RequiredGroups $Groups -ExpectedUPN $State.UPN -ExpectedEnabled $false
    if (-not $check.Passed) {
        throw 'AD verification failed after adding groups (see report above). This script has not enabled the account.'
    }
    Set-Stage $State 'ADGroupsVerified'
}

# A Google account found by address is accepted as ours only if it is the
# primary address (not an alias), matches the plan, and is newer than the journal.
function Confirm-OwnGoogleAccount {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$GoogleUser, [switch]$AskOperator)
    $problems = @()
    if ($GoogleUser.changePasswordAtNextLogin -eq $true) { $problems += 'requires a password change at next login' }
    if ($GoogleUser.primaryEmail -ine $State.GoogleEmail) { $problems += "address belongs to $($GoogleUser.primaryEmail)" }
    if ($State.GoogleId -and [string]$GoogleUser.id -ne $State.GoogleId) { $problems += 'different Google ID' }
    if ($GoogleUser.orgUnitPath -ine $State.GoogleOU) { $problems += "OU is $($GoogleUser.orgUnitPath)" }
    if (-not (Test-SameText $GoogleUser.name.givenName $State.First) -or -not (Test-SameText $GoogleUser.name.familyName $State.Last)) {
        $problems += "name is '$($GoogleUser.name.givenName) $($GoogleUser.name.familyName)' (garbled accents point to GAM output encoding)"
    }
    if (-not $State.GoogleId -and $GoogleUser.creationTime -and
        (ConvertTo-UtcTime $GoogleUser.creationTime) -lt (ConvertTo-UtcTime $State.CreatedUtc).AddMinutes(-5)) {
        $problems += 'created before this journal'
    }
    if ($problems.Count) {
        throw "Google account $($State.GoogleEmail) does not match this journal ($($problems -join '; ')). Review Google Admin by hand."
    }
    if ($AskOperator) {
        Confirm-Adoption 'Google' @("Address: $($GoogleUser.primaryEmail)", "OU:      $($GoogleUser.orgUnitPath)", "Created: $($GoogleUser.creationTime)", "ID:      $($GoogleUser.id)")
    }
}

function Step-GoogleAccount {
    param([Parameter(Mandatory)]$State)
    $googleUser = Get-GoogleUser $State.GoogleEmail
    $createdNow = $false

    if ($null -eq $googleUser) {
        Write-Log "Creating suspended Google account $($State.GoogleEmail) in $($State.GoogleOU)."
        $result = Invoke-Gam @('create', 'user', $State.GoogleEmail,
            'firstname', $State.First, 'lastname', $State.Last, 'ou', $State.GoogleOU,
            'password', 'random', 'changepassword', 'off', 'suspended', 'on')
        # Check three times even after an error: a write can succeed despite a failed response.
        $googleUser = Wait-GoogleUser $State.GoogleEmail 3
        if ($null -eq $googleUser) {
            if ($result.ExitCode -ne 0) {
                throw "GAM reported an error creating the Google account (exit $($result.ExitCode)): $(Get-LastLines $result.Diagnostic) The account was not found in three checks over 10 seconds. Fix the cause, then run -ResumeUser $($State.Username). If the request succeeded late, resume will find the account and ask you to confirm it."
            }
            throw 'GAM reported success but the Google account could not be read in three checks over 10 seconds. Wait a minute, then run -ResumeUser.'
        }
        if ($result.ExitCode -ne 0) { Write-Log "GAM reported exit $($result.ExitCode) but the account exists; checking it." 'WARN' }
        else { $createdNow = $true }
    }
    else {
        Write-Log "Found a Google account for $($State.GoogleEmail) from an earlier attempt; checking it matches this journal." 'WARN'
    }

    if (-not $googleUser.suspended) {
        throw "Google account $($State.GoogleEmail) is active, but it must still be suspended before activation. Review Google Admin by hand."
    }
    Confirm-OwnGoogleAccount $State $googleUser -AskOperator:(-not $createdNow)
    $State.GoogleId = [string]$googleUser.id
    Set-Stage $State 'GoogleCreated'
}

# Verifies both directories before changing either, records that activation
# has started, then enables AD and unsuspends Google. Before the 'Activating'
# stage, an active account means someone else changed it, so the run stops.
# After it, a partial activation is expected and -ResumeUser finishes it.
# A failure here never undoes a step that already succeeded.
function Step-Activate {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][AllowEmptyCollection()][array]$Groups)
    $check = Test-AccountProvisioning -Identity ([guid]$State.ADGuid) -ExpectedOU $State.ADOU -RequiredGroups $Groups -ExpectedUPN $State.UPN
    if (-not $check.Passed) { throw 'AD verification failed before activation (see report above). Nothing was enabled.' }
    $googleUser = Get-GoogleUser $State.GoogleEmail
    if ($null -eq $googleUser) { throw "Google account $($State.GoogleEmail) is missing. Review Google Admin by hand." }
    Confirm-OwnGoogleAccount $State $googleUser

    if ($State.Stage -eq 'GoogleCreated') {
        if ($check.Enabled -or -not $googleUser.suspended) {
            throw "An account is already active although activation has not started (AD enabled: $($check.Enabled); Google suspended: $($googleUser.suspended)). Review both directories by hand."
        }
        Assert-ADReadyForActivation $State
        Set-Stage $State 'Activating'
    }

    if (-not $check.Enabled) {
        Enable-ADAccount -Server $script:Server -Identity ([guid]$State.ADGuid) -ErrorAction Stop
        Write-Log 'AD account enabled.'
    }
    Invoke-SimulatedFailure 'ADEnabled'
    $check = Test-AccountProvisioning -Identity ([guid]$State.ADGuid) -ExpectedOU $State.ADOU -RequiredGroups $Groups -ExpectedUPN $State.UPN -ExpectedEnabled $true
    if (-not $check.Passed) { throw 'AD did not verify as enabled (see report above). This script has not unsuspended Google. Run -ResumeUser to retry.' }

    if ($googleUser.suspended) {
        $result = Invoke-Gam @('update', 'user', "uid:$($State.GoogleId)", 'suspended', 'off')
        if ($result.ExitCode -ne 0) {
            throw "GAM reported an error unsuspending Google (exit $($result.ExitCode)): $(Get-LastLines $result.Diagnostic) AD is enabled. Google's current state is unconfirmed; -ResumeUser re-reads it and finishes."
        }
        Write-Log 'Google account unsuspended.'
    }

    for ($i = 1; $i -le 3; $i++) {
        $googleUser = Get-GoogleUser $State.GoogleEmail
        if ($null -ne $googleUser -and -not $googleUser.suspended) { break }
        if ($i -lt 3) { Start-Sleep -Seconds 5 }
    }
    if ($null -eq $googleUser -or $googleUser.suspended) {
        throw 'At the last of three checks, Google still reported the account as suspended or could not be read. AD is enabled. Run -ResumeUser in a minute.'
    }
    Confirm-OwnGoogleAccount $State $googleUser
    Write-Host "Google:   PASS $($googleUser.primaryEmail) in $($googleUser.orgUnitPath), active" -ForegroundColor Green

    Set-Stage $State 'Complete'
    Move-Journal $State 'Completed'
    Write-Log "SUCCESS: $($State.Username) is active and verified in AD and Google."
}

function Invoke-Provision {
    param([Parameter(Mandatory)]$State)
    $groups = @(Assert-Plan $State)
    Step-ADAccount $State
    if (Test-StageBefore $State 'ADPasswordSet')    { Step-ADPassword $State }
    if (Test-StageBefore $State 'ADGroupsVerified') { Step-ADGroups $State $groups }
    if (Test-StageBefore $State 'GoogleCreated')    { Step-GoogleAccount $State }
    Step-Activate $State $groups
}

# ================================================================
# MODES
# ================================================================

function Initialize-Environment {
    Write-Host '[SETUP] Loading Active Directory and checking both tenants...' -ForegroundColor Yellow
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    if ($domain.DNSRoot -ine $Config.ADDomain) {
        throw "Connected to AD domain '$($domain.DNSRoot)'; expected '$($Config.ADDomain)'."
    }
    $script:Server   = $domain.PDCEmulator
    $script:DomainDN = $domain.DistinguishedName
    Initialize-RoleCatalog
    Get-ADOrganizationalUnit -Identity $script:BaseOU -Server $script:Server -ErrorAction Stop | Out-Null

    $script:GamPath = (Get-Command gam.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    Assert-Tenant
    Initialize-GamNotFoundCodes
    Write-Log "Connected: AD $($domain.DNSRoot) via $script:Server; Google $($Config.GoogleDomain) ($($Config.GoogleCustomerId))."
}

function Show-Preview {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][AllowEmptyCollection()][array]$Groups)
    Write-Host "`n=== ACCOUNT PREVIEW ===" -ForegroundColor Cyan
    $rows = [ordered]@{
        'Type'            = $State.AccountType
        'Role/Grade'      = $State.Role
        'Name'            = "$($State.First) $($State.Last)"
        'Username'        = $State.Username
        'UPN'             = $State.UPN
        'Google email'    = $State.GoogleEmail
        'AD OU'           = $State.ADOU
        'Google OU'       = $State.GoogleOU
        'AD groups'       = (@($Groups | ForEach-Object { $_.Name }) -join ', ')
        'AD change PW'    = $State.ADChangeAtLogon
        'Google sign-in setup' = 'Random password (generated by GAM, never shown); sign-in is Microsoft SSO'
        'Domain ctrl'     = $script:Server
    }
    foreach ($key in $rows.Keys) { Write-Host ('{0,-16} {1}' -f "${key}:", $rows[$key]) }
    Write-Host 'Live order: AD disabled -> Google suspended -> verify both -> enable both.'
}

function Invoke-NewUser {
    $simTest = $Config.SimulationTest
    $type = Read-AccountType
    if ($SimulateFailureAfter -and $type -ne 'Staff') { throw '-SimulateFailureAfter is only allowed for Staff test accounts.' }
    $role = Select-Role $type
    if ($SimulateFailureAfter -and $role.Name -ne $simTest.ADRole) {
        throw "-SimulateFailureAfter is only allowed for the '$($simTest.ADRole)' staff role."
    }
    $googleOU = Select-GoogleOU $role
    Assert-GoogleOU $googleOU
    if ($SimulateFailureAfter -and $googleOU -ine $simTest.GoogleOU) {
        throw "-SimulateFailureAfter is only allowed with Google OU '$($simTest.GoogleOU)'."
    }

    $groups = @($role.GroupNames | Select-Object -Unique | ForEach-Object { Resolve-RequiredGroup $_ })
    $optional = if ($type -eq 'Staff') { @($Config.OptionalStaffGroups) } else { @($Config.OptionalStudentGroups) }
    if ($SimulateFailureAfter -and $optional.Count) {
        Write-Host 'Optional groups are skipped for simulated-failure test runs.' -ForegroundColor Yellow
        $optional = @()
    }
    foreach ($name in $optional) {
        if (Read-YesNo "Add optional group '$name'?") { $groups += Resolve-RequiredGroup $name }
    }
    $groups = @($groups | Sort-Object DistinguishedName -Unique)

    Write-Host "`n=== USER DETAILS ===" -ForegroundColor Cyan
    $first = Read-PersonName 'First name'
    $last  = Read-PersonName 'Last name'

    # An unfinished run for the same name must be resumed or abandoned first.
    $open = @(Get-ActiveJournals | Where-Object {
        $_.State -and $_.State.First -ieq $first -and $_.State.Last -ieq $last })
    if ($open.Count) {
        $open | ForEach-Object { $_.State } | Select-Object Username, Stage, CreatedUtc | Format-Table | Out-Host
        throw 'An unfinished run exists for this name. Use -ResumeUser or -AbandonJournal before creating another account.'
    }

    # Same-name AD accounts are a warning, not proof of a duplicate person.
    $safeFirst = $first.Replace("'", "''"); $safeLast = $last.Replace("'", "''")
    $sameName = @(Get-ADUser -Server $script:Server -Filter "GivenName -eq '$safeFirst' -and Surname -eq '$safeLast'" -Properties Enabled -ErrorAction Stop)
    if ($sameName.Count) {
        $sameName | Select-Object SamAccountName, Enabled, DistinguishedName | Format-Table -Wrap | Out-Host
        if (-not (Read-YesNo 'AD already has account(s) with this name. Is this a different person?')) {
            Write-Log 'Stopped by operator: possible duplicate person.'
            return
        }
    }

    Write-Host 'Checking usernames in AD and Google...' -ForegroundColor Yellow
    $recommended = Get-RecommendedUsername $first $last
    if ($recommended) {
        Write-Host "Recommended username: $recommended" -ForegroundColor Green
        $usernamePrompt = "Username [Enter for $recommended]"
    }
    else {
        Write-Host 'No username can be generated from this name (no Latin letters). Enter one manually.' -ForegroundColor Yellow
        $usernamePrompt = 'Username (letters and digits, up to 20)'
    }
    do {
        $username = (Read-Host $usernamePrompt).Trim().ToLowerInvariant()
        if (-not $username) { $username = $recommended }
        if (-not $username) { $available = $false; continue }
        if ($SimulateFailureAfter -and -not $username.StartsWith($simTest.UsernamePrefix)) {
            Write-Host "Simulated-failure test accounts must use a username starting with '$($simTest.UsernamePrefix)'." -ForegroundColor Yellow
            $available = $false
            continue
        }
        $available = Test-UsernameAvailable $username
        if (-not $available) { Write-Host "'$username' is invalid or already in use in AD or Google." -ForegroundColor Yellow }
    } until ($available)

    $adChange = Read-YesNo 'Require AD password change at first logon?'

    $state = [pscustomobject]@{
        Version         = $JournalVersion
        Username        = $username
        First           = $first
        Last            = $last
        AccountType     = $type
        Role            = $role.Name
        ADOU            = $role.ADOU
        UPN             = "$username@$($Config.UpnSuffix)"
        GoogleEmail     = "$username@$($Config.GoogleDomain)"
        GoogleOU        = $googleOU
        GroupDNs        = @($groups | ForEach-Object { $_.DistinguishedName })
        ADChangeAtLogon = $adChange
        Operator        = "$env:USERDOMAIN\$env:USERNAME"
        CreatedUtc      = ''
        Stage           = 'Planned'
        ADGuid          = ''
        GoogleId        = ''
    }
    $null = Assert-Plan $state
    Show-Preview $state $groups

    if (-not $script:IsLive) {
        Write-Log "DRY RUN complete for $username. No directory changes were made."
        return
    }

    if ((Read-Host "`nType CREATE to create '$username' in AD and Google") -cne 'CREATE') {
        Write-Log 'Cancelled before any changes.'
        return
    }
    $script:ADSecret = Read-NonEmptySecret 'AD initial password'

    # Final re-checks immediately before the first write.
    Assert-Tenant
    if (-not (Test-UsernameAvailable $username)) { throw "Username '$username' is no longer available. Nothing was changed." }

    $state.CreatedUtc = (Get-Date).ToUniversalTime().ToString('o')
    New-Journal $state
    $script:CurrentState = $state
    Invoke-Provision $state
}

function Invoke-Resume {
    $path = Get-JournalPath $ResumeUser
    if (-not (Test-Path -LiteralPath $path)) { throw "No unfinished journal for '$ResumeUser' in $script:JournalDir." }
    $state = Read-Journal $path
    if ($state.Version -ne $JournalVersion) { throw "Journal version $($state.Version) is not supported by script $ScriptVersion." }
    if ($state.Username -ine $ResumeUser) { throw 'Journal file name and contents do not match.' }
    if ($script:StageOrder -cnotcontains $state.Stage) { throw "Journal stage '$($state.Stage)' is not recognized." }
    if ($state.Stage -ceq 'Complete') {
        # The run finished but archiving the journal failed last time.
        Move-Journal $state 'Completed'
        Write-Host 'This run had already completed; its journal is now archived. Use -VerifyUser to check the account.' -ForegroundColor Green
        return
    }

    $state | Select-Object Username, First, Last, ADOU, GoogleOU, Stage, CreatedUtc, Operator | Format-List | Out-Host
    if ((Read-Host 'Type RESUME to continue this exact run') -cne 'RESUME') {
        Write-Log 'Resume cancelled.'
        return
    }
    $script:CurrentState = $state
    Write-Log "Resuming $($state.Username) from stage $($state.Stage)."
    Invoke-Provision $state
}

# Shows what exists in each directory, then releases the journal. Changes no accounts.
function Invoke-Abandon {
    $path = Get-JournalPath $AbandonJournal
    if (-not (Test-Path -LiteralPath $path)) { throw "No unfinished journal for '$AbandonJournal'." }
    $state = Read-Journal $path
    $state | Select-Object Username, First, Last, ADOU, GoogleOU, Stage, ADGuid, GoogleId, CreatedUtc | Format-List | Out-Host

    Write-Host '=== CURRENT DIRECTORY STATE (read only) ===' -ForegroundColor Cyan
    $lookupFailed = $false
    try {
        $ad = Get-ADUserBySam $state.Username
        if ($null -eq $ad) { Write-Host "AD:     no account named $($state.Username)" }
        else { Write-Host "AD:     $($ad.DistinguishedName) (enabled: $($ad.Enabled))" }
    }
    catch {
        Write-Host "AD:     lookup failed: $($_.Exception.Message)" -ForegroundColor Yellow
        $lookupFailed = $true
    }
    try {
        $google = Get-GoogleUser $state.GoogleEmail
        if ($null -eq $google) { Write-Host "Google: no account for $($state.GoogleEmail)" }
        else { Write-Host "Google: $($google.primaryEmail) in $($google.orgUnitPath) (suspended: $($google.suspended))" }
    }
    catch {
        Write-Host "Google: lookup failed: $($_.Exception.Message)" -ForegroundColor Yellow
        $lookupFailed = $true
    }
    if ($lookupFailed) {
        throw "Could not read both directories, so the journal was not released. Try again when AD and Google are reachable, or delete $path by hand if you are certain."
    }

    Write-Host "`nThis releases the journal only. It does NOT change or delete any account." -ForegroundColor Yellow
    Write-Host 'Finish or remove the accounts above by hand first, so the username is not left half-provisioned.'
    if ((Read-Host 'Type ABANDON to release this journal') -cne 'ABANDON') {
        Write-Log 'Abandon cancelled.'
        return
    }
    Move-Journal $state 'Abandoned'
}

function Invoke-VerifyUser {
    Write-Host "`n[VERIFY] Reading $VerifyUser from AD and Google..." -ForegroundColor Yellow
    $account = Get-ADUser -Identity $VerifyUser -Server $script:Server -Properties Enabled, UserPrincipalName -ErrorAction Stop
    $actualOU = Get-ParentDN $account.DistinguishedName

    if ($ExpectedStaffOU) {
        $role = @($script:Roles | Where-Object { $_.Type -eq 'Staff' -and $_.Name -ieq $ExpectedStaffOU }) | Select-Object -First 1
        if ($null -eq $role) { throw "Unknown staff OU '$ExpectedStaffOU'. Use a name from StaffRoles in the configuration." }
    }
    elseif ($ExpectedGrade -ge 0) {
        $role = @($script:Roles | Where-Object { $_.Type -eq 'Student' -and $_.Grade -eq $ExpectedGrade }) | Select-Object -First 1
        if ($null -eq $role) { throw "Grade $ExpectedGrade is not configured." }
    }
    else {
        $role = Get-RoleByADOU $actualOU
        if ($null -eq $role) { throw "Current OU '$actualOU' is not a configured role. Use -ExpectedStaffOU or -ExpectedGrade." }
        Write-Host '[NOTE] No expected role given; checking the rules for the CURRENT OU. Add -ExpectedStaffOU or -ExpectedGrade to catch a misplaced account.' -ForegroundColor Yellow
    }
    Write-Host "Expected role/grade: $($role.Name)" -ForegroundColor Cyan

    $groups = @($role.GroupNames | Select-Object -Unique | ForEach-Object { Resolve-RequiredGroup $_ })
    $adResult = Test-AccountProvisioning -Identity $account.ObjectGUID -ExpectedOU $role.ADOU -RequiredGroups $groups `
        -ExpectedUPN "$($account.SamAccountName)@$($Config.UpnSuffix)"

    $adActive = [bool]$account.Enabled
    Write-Host "AD state: $(if ($adActive) { 'ACTIVE' } else { 'DISABLED' })" -ForegroundColor $(if ($adActive) { 'Green' } else { 'Red' })

    Write-Host "`n=== GOOGLE VERIFICATION ===" -ForegroundColor Cyan
    $email = "$($account.SamAccountName)@$($Config.GoogleDomain)"
    $googleUser = Get-GoogleUser $email
    $failures = @()
    $differences = @()
    if (-not $adResult.Passed) { $failures += 'AD OU/groups/UPN' }
    if (-not $adActive) { $failures += 'AD disabled' }

    if ($null -eq $googleUser) {
        Write-Host "Account:  FAIL no Google account for $email" -ForegroundColor Red
        $failures += 'Google account missing'
    }
    else {
        $primaryOK = $googleUser.primaryEmail -ieq $email
        $activeOK  = -not $googleUser.suspended
        $ouOK      = $googleUser.orgUnitPath -ieq $role.GoogleOU
        # An OU from this role type's override menu is an approved alternative;
        # any other OU is outside policy and fails.
        $ouApproved = $ouOK -or (@(Get-GoogleOUChoices $role.Type) -icontains $googleUser.orgUnitPath)
        $nameOK    = (Test-SameText $googleUser.name.givenName $account.GivenName) -and (Test-SameText $googleUser.name.familyName $account.Surname)
        $ouText  = "FAIL - not an approved $($role.Type) OU (actual: $($googleUser.orgUnitPath); recommended: $($role.GoogleOU))"
        $ouColor = 'Red'
        if ($ouApproved) {
            $ouText  = "APPROVED ALTERNATIVE (actual: $($googleUser.orgUnitPath); recommended: $($role.GoogleOU))"
            $ouColor = 'Yellow'
        }
        if ($ouOK) { $ouText = 'PASS'; $ouColor = 'Green' }
        Write-Host "Address:  $(if ($primaryOK) { 'PASS' } else { "FAIL (alias of $($googleUser.primaryEmail))" })" -ForegroundColor $(if ($primaryOK) { 'Green' } else { 'Red' })
        Write-Host "State:    $(if ($activeOK) { 'ACTIVE' } else { 'SUSPENDED' })" -ForegroundColor $(if ($activeOK) { 'Green' } else { 'Red' })
        Write-Host "OU:       $ouText" -ForegroundColor $ouColor
        Write-Host "Name:     $(if ($nameOK) { 'PASS' } else { "DIFFERS (Google: $($googleUser.name.givenName) $($googleUser.name.familyName))" })" -ForegroundColor $(if ($nameOK) { 'Green' } else { 'Yellow' })
        if (-not $primaryOK) { $failures += 'Google address is an alias' }
        if (-not $activeOK)  { $failures += 'Google suspended' }
        if (-not $ouApproved) { $failures += "Google OU '$($googleUser.orgUnitPath)' is not an approved $($role.Type) OU" }
        elseif (-not $ouOK)   { $differences += "Google OU is an approved alternative ($($googleUser.orgUnitPath))" }
        if (-not $nameOK)    { $differences += 'Google name' }
    }

    if ($failures.Count) {
        $script:ExitCode = 1
        $summary = "FAIL: $($failures -join '; ')"
        $level = 'WARN'
    }
    elseif ($differences.Count) {
        $script:ExitCode = 2
        $summary = "PASS WITH DIFFERENCES: $($differences -join '; ')"
        $level = 'WARN'
    }
    else {
        $summary = 'PASS'
        $level = 'INFO'
    }
    Write-Host "`nOVERALL:  $summary" -ForegroundColor $(if ($failures.Count) { 'Red' } elseif ($differences.Count) { 'Yellow' } else { 'Green' })
    Write-Log "VERIFY $($account.SamAccountName): $summary" $level
    Write-Host 'Read only. Extra group memberships are not evaluated.'
}

function Invoke-CheckMappings {
    $failed = $false

    Write-Host "`n=== AD OUs AND GROUPS ===" -ForegroundColor Cyan
    $existing = @(Get-ADOrganizationalUnit -Server $script:Server -SearchBase $script:BaseOU -SearchScope Subtree -Filter * -ErrorAction Stop |
        ForEach-Object { $_.DistinguishedName })
    foreach ($role in $script:Roles) {
        $found = $existing -icontains $role.ADOU
        Write-Host "[$(if ($found) { 'FOUND' } else { 'MISSING' })] $($role.Type): $($role.Name) - $($role.ADOU)" -ForegroundColor $(if ($found) { 'Green' } else { 'Red' })
        if (-not $found) { $failed = $true }
        foreach ($name in $role.GroupNames) {
            try {
                $group = Resolve-RequiredGroup $name
                Write-Host "    [GROUP OK] $($group.Name) ($($group.GroupCategory))" -ForegroundColor Green
            }
            catch {
                Write-Host "    [GROUP ERROR] $($_.Exception.Message)" -ForegroundColor Red
                $failed = $true
            }
        }
    }

    Write-Host "`n=== GOOGLE OUs ===" -ForegroundColor Cyan
    foreach ($path in @(@(Get-GoogleOUChoices 'Staff') + @(Get-GoogleOUChoices 'Student'))) {
        try {
            Assert-GoogleOU $path
            Write-Host "[FOUND] $path" -ForegroundColor Green
        }
        catch {
            Write-Host "[MISSING] $path - $($_.Exception.Message)" -ForegroundColor Red
            $failed = $true
        }
    }

    Write-Host "`n=== GAM ===" -ForegroundColor Cyan
    Write-Host "Tenant check PASS. 'Not found' exit codes this run: user $script:GamUserMissingCode, group $script:GamGroupMissingCode." -ForegroundColor Green

    if ($failed) {
        $script:ExitCode = 1
        Write-Log 'CHECK MAPPINGS: one or more items failed. Fix them before creating accounts.' 'WARN'
    }
    else { Write-Log 'CHECK MAPPINGS: all AD OUs, AD groups and Google OUs resolved.' }
}

# ================================================================
# MAIN
# ================================================================
$script:ADSecret     = $null
$script:CurrentState = $null
$script:ExitCode     = 0
$runEnded = $false
$lock     = $null

try {
    if ($script:IsLive -or $ResumeUser -or $AbandonJournal) { $lock = Open-ProvisioningLock }
    Initialize-Environment

    if     ($CheckMappings)  { Invoke-CheckMappings }
    elseif ($VerifyUser)     { Invoke-VerifyUser }
    elseif ($ResumeUser)     { Invoke-Resume }
    elseif ($AbandonJournal) { Invoke-Abandon }
    else                     { Invoke-NewUser }
    $runEnded = $true
}
catch {
    $runEnded = $true
    $script:ExitCode = 1
    # Messages come from this script, AD or GAM diagnostics; none contain passwords.
    Write-Log "STOPPED: $($_.Exception.Message) (script line $($_.InvocationInfo.ScriptLineNumber))" 'ERROR'
    $state = $script:CurrentState
    if ($state -and $state.Stage -ne 'Complete') {
        Write-Log "Unfinished run for '$($state.Username)' at stage '$($state.Stage)'. Do not create another account for this person. Fix the cause, then run: -ResumeUser $($state.Username)" 'WARN'
    }
}
finally {
    if (-not $runEnded) {
        # Reached only when the run was interrupted (for example Ctrl+C).
        $note = 'Run ended before finishing (Ctrl+C or interrupted).'
        if ($script:CurrentState -and $script:CurrentState.Stage -ne 'Complete') {
            $note += " Unfinished: $($script:CurrentState.Username) at stage $($script:CurrentState.Stage); use -ResumeUser."
        }
        try { Write-Log $note 'WARN' } catch { }
    }
    if ($script:ADSecret) { $script:ADSecret.Dispose(); $script:ADSecret = $null }
    if ($lock) { $lock.Dispose() }
    Write-Host "Log: $script:LogPath" -ForegroundColor Cyan
}

exit $script:ExitCode
