<#
.SYNOPSIS
    Token Analyzer - Inspect and validate OAuth tokens for incident response
    
.DESCRIPTION
    This script helps incident responders analyze OAuth access tokens and 
    refresh tokens obtained during phishing investigations. It decodes JWT
    tokens, extracts claims, and checks validity.
    
.PARAMETER Token
    The JWT access token to analyze
    
.PARAMETER RefreshToken
    Refresh token to check (not decoded - just checked for presence)
    
.PARAMETER ExportPath
    Path to export analysis results
    
.EXAMPLE
    .\token-analyzer.ps1 -Token "eyJ0eXAiOiJKV1QiLCJhbGciOi..."
    
.EXAMPLE
    .\token-analyzer.ps1 -Token $accessToken -ExportPath "C:\IR\token-analysis.json"
    
.NOTES
    Author: Security Research Team
    Version: 1.0
    Last Updated: November 2025
    
    DISCLAIMER: This tool is for authorized incident response and security 
    research only. Do not use on tokens without proper authorization.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true, Position=0)]
    [string]$Token,
    
    [Parameter(Mandatory=$false)]
    [string]$RefreshToken,
    
    [Parameter(Mandatory=$false)]
    [string]$ExportPath
)

# Color output helpers
function Write-Success { param($Message) Write-Host "[+] $Message" -ForegroundColor Green }
function Write-Warning { param($Message) Write-Host "[!] $Message" -ForegroundColor Yellow }
function Write-Error { param($Message) Write-Host "[-] $Message" -ForegroundColor Red }
function Write-Info { param($Message) Write-Host "[*] $Message" -ForegroundColor Cyan }

# Decode Base64URL
function ConvertFrom-Base64Url {
    param([string]$Base64Url)
    
    $Base64 = $Base64Url.Replace('-', '+').Replace('_', '/')
    switch ($Base64.Length % 4) {
        2 { $Base64 += '==' }
        3 { $Base64 += '=' }
    }
    
    try {
        return [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Base64))
    }
    catch {
        return $null
    }
}

# Parse JWT Token
function Parse-JwtToken {
    param([string]$JwtToken)
    
    $parts = $JwtToken.Split('.')
    
    if ($parts.Count -ne 3) {
        Write-Error "Invalid JWT format - expected 3 parts, got $($parts.Count)"
        return $null
    }
    
    $header = ConvertFrom-Base64Url $parts[0] | ConvertFrom-Json
    $payload = ConvertFrom-Base64Url $parts[1] | ConvertFrom-Json
    
    return @{
        Header = $header
        Payload = $payload
        Signature = $parts[2]
    }
}

# Convert Unix timestamp to DateTime
function ConvertFrom-UnixTime {
    param([long]$UnixTime)
    return [DateTimeOffset]::FromUnixTimeSeconds($UnixTime).LocalDateTime
}

# Main analysis
function Analyze-Token {
    param($ParsedToken)
    
    $payload = $ParsedToken.Payload
    $analysis = @{
        TokenInfo = @{}
        UserInfo = @{}
        SecurityInfo = @{}
        RiskIndicators = @()
    }
    
    # Token Information
    if ($payload.iat) { 
        $analysis.TokenInfo.IssuedAt = ConvertFrom-UnixTime $payload.iat 
    }
    if ($payload.exp) { 
        $analysis.TokenInfo.ExpiresAt = ConvertFrom-UnixTime $payload.exp
        $analysis.TokenInfo.IsExpired = (Get-Date) -gt $analysis.TokenInfo.ExpiresAt
    }
    if ($payload.nbf) { 
        $analysis.TokenInfo.NotBefore = ConvertFrom-UnixTime $payload.nbf 
    }
    if ($payload.aud) { $analysis.TokenInfo.Audience = $payload.aud }
    if ($payload.iss) { $analysis.TokenInfo.Issuer = $payload.iss }
    if ($payload.appid) { $analysis.TokenInfo.AppId = $payload.appid }
    if ($payload.app_displayname) { $analysis.TokenInfo.AppName = $payload.app_displayname }
    
    # User Information
    if ($payload.upn) { $analysis.UserInfo.UPN = $payload.upn }
    if ($payload.unique_name) { $analysis.UserInfo.UniqueName = $payload.unique_name }
    if ($payload.name) { $analysis.UserInfo.DisplayName = $payload.name }
    if ($payload.oid) { $analysis.UserInfo.ObjectId = $payload.oid }
    if ($payload.tid) { $analysis.UserInfo.TenantId = $payload.tid }
    if ($payload.email) { $analysis.UserInfo.Email = $payload.email }
    
    # Security Information
    if ($payload.scp) { $analysis.SecurityInfo.Scopes = $payload.scp.Split(' ') }
    if ($payload.roles) { $analysis.SecurityInfo.Roles = $payload.roles }
    if ($payload.wids) { $analysis.SecurityInfo.DirectoryRoles = $payload.wids }
    if ($payload.amr) { $analysis.SecurityInfo.AuthMethods = $payload.amr }
    if ($payload.ipaddr) { $analysis.SecurityInfo.IPAddress = $payload.ipaddr }
    if ($payload.deviceid) { $analysis.SecurityInfo.DeviceId = $payload.deviceid }
    if ($payload.acct) { $analysis.SecurityInfo.AccountType = $payload.acct }
    
    # Risk Analysis
    $highRiskScopes = @('Mail.ReadWrite', 'Mail.Send', 'Files.ReadWrite.All', 
                        'Directory.ReadWrite.All', 'User.ReadWrite.All')
    
    if ($analysis.SecurityInfo.Scopes) {
        foreach ($scope in $highRiskScopes) {
            if ($analysis.SecurityInfo.Scopes -contains $scope) {
                $analysis.RiskIndicators += "High-risk scope: $scope"
            }
        }
    }
    
    if (-not $analysis.SecurityInfo.AuthMethods -or 
        $analysis.SecurityInfo.AuthMethods -notcontains 'mfa') {
        $analysis.RiskIndicators += "No MFA claim present"
    }
    
    if ($analysis.SecurityInfo.DeviceId -eq $null) {
        $analysis.RiskIndicators += "No device binding"
    }
    
    return $analysis
}

# Main execution
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "       TOKEN ANALYZER v1.0" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Parse the token
Write-Info "Parsing JWT token..."
$parsed = Parse-JwtToken -JwtToken $Token

if ($null -eq $parsed) {
    Write-Error "Failed to parse token"
    exit 1
}

# Display Header
Write-Host ""
Write-Host "=== JWT HEADER ===" -ForegroundColor Yellow
$parsed.Header | Format-List

# Display Payload (formatted)
Write-Host "=== JWT PAYLOAD ===" -ForegroundColor Yellow
$parsed.Payload | ConvertTo-Json -Depth 10

# Perform analysis
Write-Host ""
Write-Host "=== ANALYSIS ===" -ForegroundColor Yellow
$analysis = Analyze-Token -ParsedToken $parsed

Write-Host ""
Write-Host "--- Token Information ---" -ForegroundColor Cyan
$analysis.TokenInfo.GetEnumerator() | ForEach-Object {
    $value = $_.Value
    if ($_.Key -eq "IsExpired") {
        if ($value) { Write-Error "$($_.Key): $value" }
        else { Write-Success "$($_.Key): $value" }
    } else {
        Write-Host "  $($_.Key): $value"
    }
}

Write-Host ""
Write-Host "--- User Information ---" -ForegroundColor Cyan
$analysis.UserInfo.GetEnumerator() | ForEach-Object {
    Write-Host "  $($_.Key): $($_.Value)"
}

Write-Host ""
Write-Host "--- Security Information ---" -ForegroundColor Cyan
$analysis.SecurityInfo.GetEnumerator() | ForEach-Object {
    if ($_.Value -is [array]) {
        Write-Host "  $($_.Key):"
        $_.Value | ForEach-Object { Write-Host "    - $_" }
    } else {
        Write-Host "  $($_.Key): $($_.Value)"
    }
}

Write-Host ""
Write-Host "--- Risk Indicators ---" -ForegroundColor Cyan
if ($analysis.RiskIndicators.Count -eq 0) {
    Write-Success "No significant risk indicators detected"
} else {
    foreach ($risk in $analysis.RiskIndicators) {
        Write-Warning $risk
    }
}

# Check refresh token
if ($RefreshToken) {
    Write-Host ""
    Write-Host "--- Refresh Token ---" -ForegroundColor Cyan
    Write-Warning "Refresh token provided (length: $($RefreshToken.Length) chars)"
    Write-Warning "Refresh tokens should be revoked for compromised accounts!"
}

# Export if requested
if ($ExportPath) {
    Write-Host ""
    Write-Info "Exporting analysis to: $ExportPath"
    
    $export = @{
        AnalysisTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Header = $parsed.Header
        Payload = $parsed.Payload
        Analysis = $analysis
        HasRefreshToken = ($null -ne $RefreshToken)
    }
    
    $export | ConvertTo-Json -Depth 10 | Out-File -FilePath $ExportPath -Encoding UTF8
    Write-Success "Export complete"
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "       ANALYSIS COMPLETE" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Return analysis object for pipeline use
return $analysis
