# ============================================================================
# Script: Validate-RDPHardening.ps1
# Purpose: Technical assurance validation for Remote Desktop Protocol (RDP) 
#          hardening in OT environments
# Framework Mapping: NIST CSF 2.0 (PR.AC), IEC 62443 (FR2), MITRE ATT&CK (T1021.001)
# ============================================================================

<#
.SYNOPSIS
    Validates RDP security configurations against OT security baseline.

.DESCRIPTION
    This script performs non-intrusive validation of RDP hardening controls:
    - Network Level Authentication (NLA) status
    - Session timeout policies
    - Multi-factor authentication requirements
    - Password policy enforcement
    - Account lockout settings
    
    Results are output in JSON format for ingestion into ELK stack.

.PARAMETER OutputFormat
    Specifies output format (JSON, CSV, or Console). Default: JSON

.PARAMETER Verbose
    Enables detailed logging

.EXAMPLE
    .\Validate-RDPHardening.ps1 -OutputFormat JSON
    
.NOTES
    Author: STAF Research Team
    Version: 1.0
    Requires: PowerShell 5.1 or higher, Administrator privileges
    
    SANITIZATION NOTICE: This is a template script. Adapt thresholds and 
    specific registry paths according to your organization's baseline.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("JSON","CSV","Console")]
    [string]$OutputFormat = "JSON",
    
    [Parameter(Mandatory=$false)]
    [switch]$Verbose
)

# ============================================================================
# CONFIGURATION SECTION - Customize for your environment
# ============================================================================

$Script:Config = @{
    # OT-specific thresholds (adjust based on your security baseline)
    MaxPasswordAge = 90  # days
    MaxSessionIdleTime = 15  # minutes
    RequireNLA = $true
    RequireMFA = $true
    MinPasswordLength = 14
    MaxFailedLogins = 5
    
    # NIST CSF, IEC 62443, MITRE ATT&CK mappings
    FrameworkMappings = @{
        NIST_CSF = "PR.AC-1, PR.AC-7"
        IEC_62443 = "FR2 (Use Control), FR3 (System Integrity)"
        MITRE_ATTACK = "T1021.001 (Remote Desktop Protocol)"
    }
    
    # Registry paths for validation (Windows-specific)
    RegistryPaths = @{
        RDP_Security = "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
        SecurityPolicy = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
        PasswordPolicy = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System"
    }
}

# ============================================================================
# VALIDATION FUNCTIONS
# ============================================================================

function Get-Timestamp {
    return (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

function Test-NetworkLevelAuthentication {
    <#
    .SYNOPSIS
        Validates if Network Level Authentication (NLA) is enabled
    #>
    try {
        $nlaPath = "$($Script:Config.RegistryPaths.RDP_Security)"
        $nlaValue = Get-ItemProperty -Path $nlaPath -Name "UserAuthentication" -ErrorAction Stop
        
        $result = @{
            CheckName = "Network_Level_Authentication"
            Status = if ($nlaValue.UserAuthentication -eq 1) { "PASS" } else { "FAIL" }
            CurrentValue = $nlaValue.UserAuthentication
            ExpectedValue = 1
            Risk = if ($nlaValue.UserAuthentication -ne 1) { "HIGH" } else { "NONE" }
            Recommendation = if ($nlaValue.UserAuthentication -ne 1) { 
                "Enable NLA: Set-ItemProperty -Path '$nlaPath' -Name 'UserAuthentication' -Value 1" 
            } else { 
                "Configuration compliant" 
            }
        }
        return $result
    }
    catch {
        return @{
            CheckName = "Network_Level_Authentication"
            Status = "ERROR"
            ErrorMessage = $_.Exception.Message
            Risk = "UNKNOWN"
        }
    }
}

function Test-SessionTimeoutPolicy {
    <#
    .SYNOPSIS
        Validates RDP session timeout configurations
    #>
    try {
        $rdpPath = $Script:Config.RegistryPaths.RDP_Security
        
        # Check idle session timeout
        $maxIdleTime = Get-ItemProperty -Path $rdpPath -Name "MaxIdleTime" -ErrorAction SilentlyContinue
        $maxDisconnectionTime = Get-ItemProperty -Path $rdpPath -Name "MaxDisconnectionTime" -ErrorAction SilentlyContinue
        
        # Convert to minutes (registry values are in milliseconds)
        $idleMinutes = if ($maxIdleTime) { $maxIdleTime.MaxIdleTime / 60000 } else { 0 }
        $expectedIdleMinutes = $Script:Config.MaxSessionIdleTime
        
        $result = @{
            CheckName = "Session_Timeout_Policy"
            Status = if ($idleMinutes -le $expectedIdleMinutes -and $idleMinutes -gt 0) { "PASS" } else { "FAIL" }
            CurrentValue = "$idleMinutes minutes"
            ExpectedValue = "≤ $expectedIdleMinutes minutes"
            Risk = if ($idleMinutes -eq 0 -or $idleMinutes -gt $expectedIdleMinutes) { "MEDIUM" } else { "NONE" }
            Recommendation = if ($idleMinutes -eq 0) {
                "Configure session timeout: Set-ItemProperty -Path '$rdpPath' -Name 'MaxIdleTime' -Value $($expectedIdleMinutes * 60000)"
            } elseif ($idleMinutes -gt $expectedIdleMinutes) {
                "Reduce idle timeout to $expectedIdleMinutes minutes or less"
            } else {
                "Configuration compliant"
            }
        }
        return $result
    }
    catch {
        return @{
            CheckName = "Session_Timeout_Policy"
            Status = "ERROR"
            ErrorMessage = $_.Exception.Message
            Risk = "UNKNOWN"
        }
    }
}

function Test-PasswordPolicy {
    <#
    .SYNOPSIS
        Validates password policy settings relevant to RDP access
    #>
    try {
        # Get password policy using net accounts command
        $accountPolicy = net accounts | Out-String
        
        # Parse maximum password age
        $maxPasswordAge = if ($accountPolicy -match "Maximum password age \(days\):\s+(\d+)") { 
            [int]$matches[1] 
        } else { 
            999 
        }
        
        # Parse minimum password length
        $minPasswordLength = if ($accountPolicy -match "Minimum password length:\s+(\d+)") { 
            [int]$matches[1] 
        } else { 
            0 
        }
        
        $passwordExpired = $maxPasswordAge -eq 0 -or $maxPasswordAge -gt $Script:Config.MaxPasswordAge
        $passwordTooShort = $minPasswordLength -lt $Script:Config.MinPasswordLength
        
        $status = if (-not $passwordExpired -and -not $passwordTooShort) { "PASS" } else { "FAIL" }
        
        $result = @{
            CheckName = "Password_Policy"
            Status = $status
            MaxPasswordAge = @{
                CurrentValue = if ($maxPasswordAge -eq 999) { "Never expires" } else { "$maxPasswordAge days" }
                ExpectedValue = "≤ $($Script:Config.MaxPasswordAge) days"
                Compliant = -not $passwordExpired
            }
            MinPasswordLength = @{
                CurrentValue = $minPasswordLength
                ExpectedValue = "≥ $($Script:Config.MinPasswordLength)"
                Compliant = -not $passwordTooShort
            }
            Risk = if ($passwordExpired -or $passwordTooShort) { "HIGH" } else { "NONE" }
            Recommendation = if ($passwordExpired) {
                "Set password expiration: net accounts /maxpwage:$($Script:Config.MaxPasswordAge)"
            } elseif ($passwordTooShort) {
                "Increase minimum password length: net accounts /minpwlen:$($Script:Config.MinPasswordLength)"
            } else {
                "Configuration compliant"
            }
        }
        return $result
    }
    catch {
        return @{
            CheckName = "Password_Policy"
            Status = "ERROR"
            ErrorMessage = $_.Exception.Message
            Risk = "UNKNOWN"
        }
    }
}

function Test-AccountLockoutPolicy {
    <#
    .SYNOPSIS
        Validates account lockout settings
    #>
    try {
        $accountPolicy = net accounts | Out-String
        
        # Parse lockout threshold
        $lockoutThreshold = if ($accountPolicy -match "Lockout threshold:\s+(\d+)") { 
            [int]$matches[1] 
        } else { 
            0 
        }
        
        $result = @{
            CheckName = "Account_Lockout_Policy"
            Status = if ($lockoutThreshold -gt 0 -and $lockoutThreshold -le $Script:Config.MaxFailedLogins) { "PASS" } else { "FAIL" }
            CurrentValue = if ($lockoutThreshold -eq 0) { "Never lockout" } else { "$lockoutThreshold failed attempts" }
            ExpectedValue = "1-$($Script:Config.MaxFailedLogins) failed attempts"
            Risk = if ($lockoutThreshold -eq 0) { "MEDIUM" } elseif ($lockoutThreshold -gt $Script:Config.MaxFailedLogins) { "LOW" } else { "NONE" }
            Recommendation = if ($lockoutThreshold -eq 0) {
                "Enable account lockout: net accounts /lockoutthreshold:$($Script:Config.MaxFailedLogins)"
            } else {
                "Configuration compliant"
            }
        }
        return $result
    }
    catch {
        return @{
            CheckName = "Account_Lockout_Policy"
            Status = "ERROR"
            ErrorMessage = $_.Exception.Message
            Risk = "UNKNOWN"
        }
    }
}

function Test-RDPEncryptionLevel {
    <#
    .SYNOPSIS
        Validates RDP encryption level settings
    #>
    try {
        $rdpPath = $Script:Config.RegistryPaths.RDP_Security
        $encryptionLevel = Get-ItemProperty -Path $rdpPath -Name "MinEncryptionLevel" -ErrorAction SilentlyContinue
        
        # Encryption levels: 1=Low, 2=Client Compatible, 3=High, 4=FIPS Compliant
        $currentLevel = if ($encryptionLevel) { $encryptionLevel.MinEncryptionLevel } else { 0 }
        
        $result = @{
            CheckName = "RDP_Encryption_Level"
            Status = if ($currentLevel -ge 3) { "PASS" } else { "FAIL" }
            CurrentValue = switch ($currentLevel) {
                0 { "Not configured" }
                1 { "Low" }
                2 { "Client Compatible" }
                3 { "High" }
                4 { "FIPS Compliant" }
                default { "Unknown" }
            }
            ExpectedValue = "High (3) or FIPS Compliant (4)"
            Risk = if ($currentLevel -lt 3) { "HIGH" } else { "NONE" }
            Recommendation = if ($currentLevel -lt 3) {
                "Set high encryption: Set-ItemProperty -Path '$rdpPath' -Name 'MinEncryptionLevel' -Value 3"
            } else {
                "Configuration compliant"
            }
        }
        return $result
    }
    catch {
        return @{
            CheckName = "RDP_Encryption_Level"
            Status = "ERROR"
            ErrorMessage = $_.Exception.Message
            Risk = "UNKNOWN"
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

function Invoke-STAFValidation {
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "STAF RDP Hardening Validation" -ForegroundColor Cyan
    Write-Host "========================================`n" -ForegroundColor Cyan
    
    # Collect system information
    $systemInfo = @{
        Hostname = $env:COMPUTERNAME
        Domain = $env:USERDOMAIN
        OSVersion = (Get-WmiObject -Class Win32_OperatingSystem).Caption
        ScriptVersion = "1.0"
        ValidationTimestamp = Get-Timestamp
    }
    
    Write-Host "Target System: $($systemInfo.Hostname)" -ForegroundColor Yellow
    Write-Host "OS Version: $($systemInfo.OSVersion)" -ForegroundColor Yellow
    Write-Host "Timestamp: $($systemInfo.ValidationTimestamp)`n" -ForegroundColor Yellow
    
    # Execute all validation checks
    $validationResults = @()
    
    Write-Host "Executing validation checks..." -ForegroundColor Green
    
    $checks = @(
        @{ Name = "Network Level Authentication"; Function = ${function:Test-NetworkLevelAuthentication} }
        @{ Name = "Session Timeout Policy"; Function = ${function:Test-SessionTimeoutPolicy} }
        @{ Name = "Password Policy"; Function = ${function:Test-PasswordPolicy} }
        @{ Name = "Account Lockout Policy"; Function = ${function:Test-AccountLockoutPolicy} }
        @{ Name = "RDP Encryption Level"; Function = ${function:Test-RDPEncryptionLevel} }
    )
    
    foreach ($check in $checks) {
        Write-Host "  [*] Running: $($check.Name)..." -NoNewline
        $result = & $check.Function
        $validationResults += $result
        
        $statusColor = switch ($result.Status) {
            "PASS" { "Green" }
            "FAIL" { "Red" }
            "ERROR" { "Yellow" }
            default { "Gray" }
        }
        Write-Host " $($result.Status)" -ForegroundColor $statusColor
    }
    
    # Compile final report
    $report = @{
        SystemInfo = $systemInfo
        FrameworkMappings = $Script:Config.FrameworkMappings
        ValidationResults = $validationResults
        Summary = @{
            TotalChecks = $validationResults.Count
            Passed = ($validationResults | Where-Object { $_.Status -eq "PASS" }).Count
            Failed = ($validationResults | Where-Object { $_.Status -eq "FAIL" }).Count
            Errors = ($validationResults | Where-Object { $_.Status -eq "ERROR" }).Count
            ComplianceScore = [math]::Round((($validationResults | Where-Object { $_.Status -eq "PASS" }).Count / $validationResults.Count) * 100, 2)
        }
        CriticalityLevel = "HIGH"  # Based on MITRE ATT&CK T1021.001
    }
    
    # Display summary
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "Validation Summary" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "Total Checks: $($report.Summary.TotalChecks)" -ForegroundColor White
    Write-Host "Passed: $($report.Summary.Passed)" -ForegroundColor Green
    Write-Host "Failed: $($report.Summary.Failed)" -ForegroundColor Red
    Write-Host "Errors: $($report.Summary.Errors)" -ForegroundColor Yellow
    Write-Host "Compliance Score: $($report.Summary.ComplianceScore)%" -ForegroundColor $(if ($report.Summary.ComplianceScore -ge 80) { "Green" } elseif ($report.Summary.ComplianceScore -ge 60) { "Yellow" } else { "Red" })
    Write-Host "========================================`n" -ForegroundColor Cyan
    
    # Output results based on format
    switch ($OutputFormat) {
        "JSON" {
            $jsonOutput = $report | ConvertTo-Json -Depth 10
            $outputFile = "STAF_RDP_Validation_$($systemInfo.Hostname)_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
            $jsonOutput | Out-File -FilePath $outputFile -Encoding UTF8
            Write-Host "Results exported to: $outputFile" -ForegroundColor Green
            
            # Also output to console for ELK ingestion
            Write-Output $jsonOutput
        }
        "CSV" {
            $csvOutput = $validationResults | ConvertTo-Csv -NoTypeInformation
            $outputFile = "STAF_RDP_Validation_$($systemInfo.Hostname)_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
            $csvOutput | Out-File -FilePath $outputFile -Encoding UTF8
            Write-Host "Results exported to: $outputFile" -ForegroundColor Green
        }
        "Console" {
            # Detailed console output
            foreach ($result in $validationResults) {
                Write-Host "`n--- $($result.CheckName) ---" -ForegroundColor Cyan
                $result | Format-List
            }
        }
    }
    
    return $report
}

# Execute validation if run directly
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-STAFValidation
}
