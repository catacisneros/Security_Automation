# Security Automation Script - PowerShell Version
# Automates security tasks on Windows systems

param(
    [Parameter(Mandatory=$false)]
    [string]$Action = "help",
    
    [Parameter(Mandatory=$false)]
    [string]$LogPath = "",
    
    [Parameter(Mandatory=$false)]
    [string]$OutputPath = ".\output",
    
    [Parameter(Mandatory=$false)]
    [int]$Hours = 24,
    
    [Parameter(Mandatory=$false)]
    [switch]$Verbose
)

# Set error action preference
$ErrorActionPreference = "Continue"

# Create output directory
if (!(Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

# Function to write colored output
function Write-ColorOutput {
    param(
        [string]$Message,
        [string]$Color = "White"
    )
    Write-Host $Message -ForegroundColor $Color
}

# Function to get recent security events
function Get-SecurityEvents {
    param([int]$Hours = 24)
    
    Write-ColorOutput "Collecting security events from the last $Hours hours..." "Yellow"
    
    try {
        $StartTime = (Get-Date).AddHours(-$Hours)
        $Events = Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            StartTime = $StartTime
        } -ErrorAction SilentlyContinue
        
        if ($Events) {
            Write-ColorOutput "Found $($Events.Count) security events" "Green"
            return $Events
        } else {
            Write-ColorOutput "No security events found in the specified time range" "Yellow"
            return @()
        }
    }
    catch {
        Write-ColorOutput "Error collecting security events: $($_.Exception.Message)" "Red"
        return @()
    }
}

# Function to analyze security events for anomalies
function Analyze-SecurityEvents {
    param([array]$Events)
    
    Write-ColorOutput "Analyzing security events for anomalies..." "Yellow"
    
    $Analysis = @{
        TotalEvents = $Events.Count
        FailedLogins = 0
        AccountLockouts = 0
        PrivilegeEscalation = 0
        SuspiciousIPs = @()
        Anomalies = @()
    }
    
    # Common security event IDs
    $SecurityEventIDs = @{
        '4625' = 'Failed login'
        '4740' = 'Account lockout'
        '4672' = 'Privilege escalation'
        '4624' = 'Successful login'
        '4634' = 'Logoff'
        '4647' = 'User initiated logoff'
    }
    
    foreach ($Event in $Events) {
        $EventID = $Event.Id.ToString()
        
        switch ($EventID) {
            '4625' { $Analysis.FailedLogins++ }
            '4740' { $Analysis.AccountLockouts++ }
            '4672' { $Analysis.PrivilegeEscalation++ }
        }
        
        # Extract IP address if available
        if ($Event.Properties.Count -gt 18) {
            $IP = $Event.Properties[18].Value
            if ($IP -and $IP -ne "-" -and $IP -ne "::1") {
                if ($Analysis.SuspiciousIPs -notcontains $IP) {
                    $Analysis.SuspiciousIPs += $IP
                }
            }
        }
    }
    
    # Detect anomalies
    if ($Analysis.FailedLogins -gt 10) {
        $Analysis.Anomalies += "High number of failed logins: $($Analysis.FailedLogins)"
    }
    
    if ($Analysis.AccountLockouts -gt 5) {
        $Analysis.Anomalies += "Multiple account lockouts: $($Analysis.AccountLockouts)"
    }
    
    if ($Analysis.SuspiciousIPs.Count -gt 20) {
        $Analysis.Anomalies += "High number of unique IPs: $($Analysis.SuspiciousIPs.Count)"
    }
    
    return $Analysis
}

# Function to export events to CSV
function Export-SecurityEvents {
    param(
        [array]$Events,
        [string]$OutputPath
    )
    
    $Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $CSVPath = Join-Path $OutputPath "security_events_$Timestamp.csv"
    
    try {
        $Events | Select-Object TimeCreated, Id, Message, Properties | 
        Export-Csv -Path $CSVPath -NoTypeInformation
        
        Write-ColorOutput "Events exported to: $CSVPath" "Green"
        return $CSVPath
    }
    catch {
        Write-ColorOutput "Error exporting events: $($_.Exception.Message)" "Red"
        return $null
    }
}

# Function to generate security report
function Generate-SecurityReport {
    param(
        [hashtable]$Analysis,
        [string]$OutputPath
    )
    
    $Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $ReportPath = Join-Path $OutputPath "security_report_$Timestamp.html"
    
    $HTML = @"
<!DOCTYPE html>
<html>
<head>
    <title>Security Analysis Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background-color: #2c3e50; color: white; padding: 20px; border-radius: 5px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .anomaly { background-color: #f8d7da; border-color: #f5c6cb; }
        .normal { background-color: #d4edda; border-color: #c3e6cb; }
        .metric { font-size: 24px; font-weight: bold; color: #2c3e50; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Security Analysis Report</h1>
        <p>Generated: $(Get-Date)</p>
    </div>
    
    <div class="section">
        <h2>Summary</h2>
        <div class="metric">Total Events: $($Analysis.TotalEvents)</div>
        <div class="metric">Failed Logins: $($Analysis.FailedLogins)</div>
        <div class="metric">Account Lockouts: $($Analysis.AccountLockouts)</div>
        <div class="metric">Privilege Escalations: $($Analysis.PrivilegeEscalation)</div>
    </div>
    
    <div class="section $(if($Analysis.Anomalies.Count -gt 0) { 'anomaly' } else { 'normal' })">
        <h2>Anomalies Detected</h2>
        $(if($Analysis.Anomalies.Count -gt 0) { 
            "<ul>" + ($Analysis.Anomalies | ForEach-Object { "<li>$_</li>" }) + "</ul>"
        } else {
            "<p>No anomalies detected</p>"
        })
    </div>
    
    <div class="section">
        <h2>Suspicious IP Addresses</h2>
        <p>Count: $($Analysis.SuspiciousIPs.Count)</p>
        <ul>
            $(if($Analysis.SuspiciousIPs.Count -gt 0) {
                $Analysis.SuspiciousIPs | ForEach-Object { "<li>$_</li>" }
            } else {
                "<li>None detected</li>"
            })
        </ul>
    </div>
</body>
</html>
"@
    
    try {
        $HTML | Out-File -FilePath $ReportPath -Encoding UTF8
        Write-ColorOutput "Security report generated: $ReportPath" "Green"
        return $ReportPath
    }
    catch {
        Write-ColorOutput "Error generating report: $($_.Exception.Message)" "Red"
        return $null
    }
}

# Function to check system security status
function Get-SystemSecurityStatus {
    Write-ColorOutput "Checking system security status..." "Yellow"
    
    $SecurityStatus = @{
        WindowsDefender = $false
        FirewallEnabled = $false
        UACEnabled = $false
        AutoUpdateEnabled = $false
    }
    
    # Check Windows Defender
    try {
        $DefenderStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($DefenderStatus) {
            $SecurityStatus.WindowsDefender = $DefenderStatus.AntivirusEnabled
        }
    }
    catch {
        Write-ColorOutput "Could not check Windows Defender status" "Yellow"
    }
    
    # Check Firewall
    try {
        $FirewallProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
        $SecurityStatus.FirewallEnabled = ($FirewallProfiles | Where-Object { $_.Enabled -eq $true }).Count -gt 0
    }
    catch {
        Write-ColorOutput "Could not check firewall status" "Yellow"
    }
    
    # Check UAC
    try {
        $UAC = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction SilentlyContinue
        $SecurityStatus.UACEnabled = $UAC.EnableLUA -eq 1
    }
    catch {
        Write-ColorOutput "Could not check UAC status" "Yellow"
    }
    
    # Check Windows Update
    try {
        $UpdateService = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue
        $SecurityStatus.AutoUpdateEnabled = $UpdateService.Status -eq "Running"
    }
    catch {
        Write-ColorOutput "Could not check Windows Update service" "Yellow"
    }
    
    return $SecurityStatus
}

# Main execution logic
switch ($Action.ToLower()) {
    "events" {
        Write-ColorOutput "=== Security Events Analysis ===" "Cyan"
        $Events = Get-SecurityEvents -Hours $Hours
        if ($Events.Count -gt 0) {
            $Analysis = Analyze-SecurityEvents -Events $Events
            $CSVPath = Export-SecurityEvents -Events $Events -OutputPath $OutputPath
            $ReportPath = Generate-SecurityReport -Analysis $Analysis -OutputPath $OutputPath
            
            Write-ColorOutput "`n=== Analysis Summary ===" "Green"
            Write-ColorOutput "Total Events: $($Analysis.TotalEvents)" "White"
            Write-ColorOutput "Failed Logins: $($Analysis.FailedLogins)" "White"
            Write-ColorOutput "Account Lockouts: $($Analysis.AccountLockouts)" "White"
            Write-ColorOutput "Anomalies: $($Analysis.Anomalies.Count)" "White"
        }
    }
    
    "status" {
        Write-ColorOutput "=== System Security Status ===" "Cyan"
        $SecurityStatus = Get-SystemSecurityStatus
        
        Write-ColorOutput "Windows Defender: $(if($SecurityStatus.WindowsDefender) { 'Enabled' } else { 'Disabled' })" "White"
        Write-ColorOutput "Firewall: $(if($SecurityStatus.FirewallEnabled) { 'Enabled' } else { 'Disabled' })" "White"
        Write-ColorOutput "UAC: $(if($SecurityStatus.UACEnabled) { 'Enabled' } else { 'Disabled' })" "White"
        Write-ColorOutput "Windows Update: $(if($SecurityStatus.AutoUpdateEnabled) { 'Enabled' } else { 'Disabled' })" "White"
    }
    
    "help" {
        Write-ColorOutput "=== Security Automation Script Help ===" "Cyan"
        Write-ColorOutput "Usage:" "Yellow"
        Write-ColorOutput "  .\security_automation.ps1 -Action <action> [options]" "White"
        Write-ColorOutput "`nActions:" "Yellow"
        Write-ColorOutput "  events  - Analyze security events and generate report" "White"
        Write-ColorOutput "  status  - Check system security status" "White"
        Write-ColorOutput "  help    - Show this help message" "White"
        Write-ColorOutput "`nOptions:" "Yellow"
        Write-ColorOutput "  -LogPath     - Path to log file (optional)" "White"
        Write-ColorOutput "  -OutputPath  - Output directory (default: .\output)" "White"
        Write-ColorOutput "  -Hours       - Hours to look back (default: 24)" "White"
        Write-ColorOutput "  -Verbose     - Enable verbose output" "White"
        Write-ColorOutput "`nExamples:" "Yellow"
        Write-ColorOutput "  .\security_automation.ps1 -Action events -Hours 48" "White"
        Write-ColorOutput "  .\security_automation.ps1 -Action status" "White"
    }
    
    default {
        Write-ColorOutput "Unknown action: $Action" "Red"
        Write-ColorOutput "Use -Action help for usage information" "Yellow"
    }
}

Write-ColorOutput "`nScript execution completed." "Green"
