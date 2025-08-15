<#
.SYNOPSIS
  Secure, idempotent WinRM bootstrap for Ansible.

.PARAMETER DnsName
  The certificate DNS name (FQDN recommended). Defaults to the host's FQDN.

.PARAMETER CertThumbprint
  Use an existing cert by thumbprint. If omitted, a self-signed cert is created (unless -NoCertCreate).

.PARAMETER NoCertCreate
  Do not create a self-signed cert if none found; script will fail instead.

.PARAMETER EnableCredSSP
  Enable CredSSP in addition to Kerberos. Disabled by default.

.PARAMETER TrustedHosts
  Comma-separated list for TrustedHosts (workgroup scenarios). Not set by default.

.PARAMETER SkipFirewall
  Do not modify firewall. Default: creates an allow rule for 5986 (TCP).

.PARAMETER Quiet
  Suppress non-error output.

.NOTES
  - Designed for production: Disables Basic auth and AllowUnencrypted.
  - Idempotent: safe to run multiple times.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
  [string] $DnsName,
  [string] $CertThumbprint,
  [switch] $NoCertCreate,
  [switch] $EnableCredSSP,
  [string] $TrustedHosts,
  [switch] $SkipFirewall,
  [switch] $Quiet
)

$ErrorActionPreference = 'Stop'

function Write-Info($msg){ if(-not $Quiet){ Write-Host "[INFO] $msg" } }

# 0) Pre-checks
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)){
  throw "Run as Administrator."
}

# 1) Determine DNS name
if (-not $DnsName) {
  try {
    $fqdn = ([System.Net.Dns]::GetHostByName(($env:COMPUTERNAME))).HostName
  } catch {
    $fqdn = $env:COMPUTERNAME
  }
  $DnsName = $fqdn
}
Write-Info "Using DNS name: $DnsName"

# 2) Certificate: obtain or create
$cert = $null
if ($CertThumbprint) {
  $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Thumbprint -eq ($CertThumbprint -replace '\s','')
  if (-not $cert) { throw "Cert with thumbprint $CertThumbprint not found in LocalMachine\My." }
} else {
  # Try to find an existing suitable cert
  $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
    $_.HasPrivateKey -and $_.EnhancedKeyUsageList.FriendlyName -contains 'Server Authentication' -and
    ($_.Subject -match "CN=$DnsName") -and $_.NotAfter -gt (Get-Date)
  } | Sort-Object NotAfter -Descending | Select-Object -First 1
  if (-not $cert) {
    if ($NoCertCreate) { throw "No suitable cert found and -NoCertCreate specified." }
    Write-Info "Creating self-signed certificate for $DnsName"
    $cert = New-SelfSignedCertificate `
      -DnsName $DnsName `
      -CertStoreLocation "Cert:\LocalMachine\My" `
      -KeyAlgorithm RSA -KeyLength 2048 `
      -HashAlgorithm SHA256 `
      -KeyExportPolicy Exportable `
      -NotAfter (Get-Date).AddYears(3)
  }
}
Write-Info "Using certificate thumbprint: $($cert.Thumbprint)"

# 3) WinRM: ensure service and HTTPS listener
Write-Info "Enabling PowerShell remoting (non-interactive)..."
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null

# Remove HTTP listener if present
$http = winrm enumerate winrm/config/Listener | Select-String -SimpleMatch "Transport = HTTP"
if ($http) {
  Write-Info "Removing HTTP listener"
  & winrm delete winrm/config/Listener?Address=*+Transport=HTTP | Out-Null
}

# Ensure HTTPS listener bound to our cert
$https = winrm enumerate winrm/config/Listener | Select-String -SimpleMatch "Transport = HTTPS"
$needNewListener = $true

if ($https) {
  $listenerInfo = (& winrm get winrm/config/Listener?Address=*+Transport=HTTPS) -join "`n"
  if ($listenerInfo -match $cert.Thumbprint) {
    $needNewListener = $false
    Write-Info "HTTPS listener already configured with desired certificate."
  } else {
    Write-Info "Existing HTTPS listener uses a different certificate; replacing."
    & winrm delete winrm/config/Listener?Address=*+Transport=HTTPS | Out-Null
  }
}

if ($needNewListener) {
  Write-Info "Creating HTTPS listener on 5986"
  & winrm create winrm/config/Listener?Address=*+Transport=HTTPS "@{Hostname=`"$DnsName`"; CertificateThumbprint=`"$($cert.Thumbprint)`"}" | Out-Null
}

# 4) Security: enforce HTTPS-only, Kerberos (optional CredSSP), no Basic, no unencrypted
Write-Info "Applying WinRM security settings"
& winrm set winrm/config "@{AllowUnencrypted=`"false`"}" | Out-Null
& winrm set winrm/config/service/auth "@{Basic=`"false`"; Kerberos=`"true`"; Negotiate=`"true`"; Certificate=`"false`"; CredSSP=`"$($EnableCredSSP.IsPresent.ToString().ToLower())`"}" | Out-Null
& winrm set winrm/config/client/auth "@{Basic=`"false`"; Digest=`"false`"; CredSSP=`"$($EnableCredSSP.IsPresent.ToString().ToLower())`"}" | Out-Null

# 5) Service settings
& winrm set winrm/config/service "@{MaxConcurrentOperationsPerUser=`"1500`"; MaxMemoryPerShellMB=`"1024`"; MaxEnvelopeSizekb=`"1024`"}" | Out-Null

# 6) CredSSP toggle
if ($EnableCredSSP) {
  Write-Info "Enabling CredSSP on server and client"
  Enable-WSManCredSSP -Role Server -Force | Out-Null
  Enable-WSManCredSSP -Role Client -DelegateComputer $DnsName -Force | Out-Null
} else {
  try { Disable-WSManCredSSP -Role Server -ErrorAction Stop | Out-Null } catch {}
  try { Disable-WSManCredSSP -Role Client -ErrorAction Stop | Out-Null } catch {}
}

# 7) TrustedHosts (workgroup)
if ($TrustedHosts) {
  Write-Info "Setting TrustedHosts: $TrustedHosts"
  Set-Item -Path WSMan:\localhost\Client\TrustedHosts -Value $TrustedHosts -Force | Out-Null
}

# 8) Firewall rule
if (-not $SkipFirewall) {
  Write-Info "Ensuring firewall allows WinRM over HTTPS (5986 TCP)"
  $rule = Get-NetFirewallRule -DisplayName "Allow WinRM HTTPS (5986)" -ErrorAction SilentlyContinue
  if (-not $rule) {
    New-NetFirewallRule -DisplayName "Allow WinRM HTTPS (5986)" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow | Out-Null
  }
}

# 9) Final validation
Write-Info "Validating WinRM connectivity on localhost:5986"
try {
  Test-WsMan -ComputerName localhost -UseSSL -ErrorAction Stop | Out-Null
  Write-Info "WinRM over HTTPS is operational."
  exit 0
} catch {
  Write-Error "WinRM validation failed: $($_.Exception.Message)"
  exit 2
}
