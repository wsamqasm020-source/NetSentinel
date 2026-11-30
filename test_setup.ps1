# NetSentinel Multi-Agent Setup Test Script

Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  NetSentinel Multi-Agent Setup Test" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

$tests = 0
$passed = 0

function Test-Check {
    param($Name, $Result, $Details = "")
    $script:tests++
    if ($Result) {
        Write-Host "[OK] $Name" -ForegroundColor Green
        if ($Details) { Write-Host "     $Details" -ForegroundColor Gray }
        $script:passed++
        return $true
    } else {
        Write-Host "[FAIL] $Name" -ForegroundColor Red
        if ($Details) { Write-Host "       $Details" -ForegroundColor Yellow }
        return $false
    }
}

# 1. Python Check
Write-Host "`n1. Environment" -ForegroundColor Yellow
$pythonVersion = try { python --version 2>&1 } catch { $null }
Test-Check "Python installed" ($pythonVersion -ne $null) $pythonVersion

# 2. File Check
Write-Host "`n2. Required Files" -ForegroundColor Yellow
Test-Check "start.py" (Test-Path "start.py")
Test-Check "run_agent.bat" (Test-Path "run_agent.bat")
Test-Check "start_server_distributed.bat" (Test-Path "start_server_distributed.bat")
Test-Check "SERVER_SETUP.md" (Test-Path "SERVER_SETUP.md")
Test-Check "CLIENT_SETUP.md" (Test-Path "CLIENT_SETUP.md")
Test-Check "agent\agent.py" (Test-Path "agent\agent.py")
Test-Check "backend\main.py" (Test-Path "backend\main.py")
Test-Check "backend\static\index.html" (Test-Path "backend\static\index.html")

# 3. Configuration Check
Write-Host "`n3. Server Configuration" -ForegroundColor Yellow
$startContent = Get-Content "start.py" -Raw
$usesAllInterfaces = $startContent -match '--host.*0\.0\.0\.0'
Test-Check "Server listens on 0.0.0.0" $usesAllInterfaces "Required for network access"

# 4. Agent Config
Write-Host "`n4. Agent Configuration" -ForegroundColor Yellow
$agentBat = Get-Content "run_agent.bat" -Raw
$hasServer = $agentBat -match 'NS_SERVER='
$hasKey = $agentBat -match 'NS_AGENT_KEY='
Test-Check "run_agent.bat configured" ($hasServer -and $hasKey)

# 5. Keys Match
Write-Host "`n5. Security Keys" -ForegroundColor Yellow
$serverBat = Get-Content "start_server_distributed.bat" -Raw
if ($serverBat -match 'NS_AGENT_KEY=([^\r\n]+)') {
    $serverKey = $matches[1].Trim()
    if ($agentBat -match 'NS_AGENT_KEY=([^\r\n]+)') {
        $clientKey = $matches[1].Trim()
        $keysMatch = $serverKey -eq $clientKey
        Test-Check "Agent keys match" $keysMatch
        Test-Check "Key length >= 32" ($serverKey.Length -ge 32) "$($serverKey.Length) chars"
    }
}

# 6. Network Info
Write-Host "`n6. Network Information" -ForegroundColor Yellow
$localIPs = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { 
    $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' 
}
if ($localIPs) {
    Write-Host "[INFO] Your IP addresses:" -ForegroundColor Cyan
    foreach ($ip in $localIPs) {
        Write-Host "       $($ip.IPAddress)" -ForegroundColor White
    }
    Write-Host "       Agents connect to: http://$($localIPs[0].IPAddress):8001" -ForegroundColor Gray
}

# 7. Firewall
Write-Host "`n7. Firewall" -ForegroundColor Yellow
$fwRule = Get-NetFirewallRule -DisplayName "*NetSentinel*" -ErrorAction SilentlyContinue
if ($fwRule) {
    Test-Check "Firewall rule exists" $true $fwRule[0].DisplayName
} else {
    Test-Check "Firewall rule exists" $false "Run: New-NetFirewallRule -DisplayName 'NetSentinel Server' -Direction Inbound -LocalPort 8001 -Protocol TCP -Action Allow"
}

# 8. Port Check
Write-Host "`n8. Port 8001" -ForegroundColor Yellow
$portUsed = netstat -an | Select-String ":8001"
if ($portUsed) {
    Write-Host "[INFO] Port 8001 is IN USE (server may be running)" -ForegroundColor Yellow
} else {
    Write-Host "[INFO] Port 8001 is AVAILABLE" -ForegroundColor Green
}

# 9. Python Modules
Write-Host "`n9. Python Dependencies" -ForegroundColor Yellow
$mods = @('fastapi', 'uvicorn', 'psutil', 'requests')
foreach ($m in $mods) {
    $check = try { python -c "import $m" 2>$null; $? } catch { $false }
    Test-Check "$m module" $check
}

# Summary
Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  SUMMARY: $passed / $tests tests passed" -ForegroundColor $(if ($passed -eq $tests) { "Green" } else { "Yellow" })
Write-Host "=============================================" -ForegroundColor Cyan

if ($passed -eq $tests) {
    Write-Host ""
    Write-Host "SUCCESS! System ready for multi-agent deployment." -ForegroundColor Green
    Write-Host ""
    Write-Host "Next steps:" -ForegroundColor Cyan
    Write-Host "  1. Server: python start.py" -ForegroundColor White
    Write-Host "  2. Agents: Edit run_agent.bat, then run as Admin" -ForegroundColor White
} else {
    Write-Host ""
    Write-Host "WARNING: Some checks failed. Review above." -ForegroundColor Yellow
}

Write-Host ""
