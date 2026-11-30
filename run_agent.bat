@echo off
REM =========================================
REM NetSentinel Agent Launcher (Client Mode)
REM Use this on devices connecting to central server
REM =========================================

REM ===========================================
REM CONFIGURATION - EDIT THESE VALUES!
REM ===========================================

REM Server IP - REPLACE WITH YOUR SERVER'S IP!
set NS_SERVER=http://192.168.1.100:8001

REM Agent Key - MUST MATCH SERVER'S NS_AGENT_KEY!
set NS_AGENT_KEY=netsentinel_secure_agent_key_12345678901234567890

REM Agent ID - Leave empty to use computer name automatically
set NS_AGENT_ID=%COMPUTERNAME%

REM ===========================================

echo.
echo =========================================
echo NetSentinel Agent (Client Mode)
echo =========================================
echo Server: %NS_SERVER%
echo Agent ID: %NS_AGENT_ID%
echo =========================================
echo.

REM Check for admin privileges
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] ERROR: This script requires Administrator privileges
    echo [!] Right-click on this file and select "Run as Administrator"
    echo.
    pause
    exit /b 1
)

echo [+] Running with Administrator privileges
echo.

REM Activate virtual environment if exists
if exist .venv\Scripts\activate.bat (
    echo [+] Activating virtual environment...
    call .venv\Scripts\activate.bat
) else (
    echo [!] Virtual environment not found
    echo [!] Please run: pip install -r requirements.txt
    echo.
    pause
    exit /b 1
)

REM Test connection to server
echo [+] Testing connection to server...
powershell -Command "$response = try { Invoke-WebRequest -Uri '%NS_SERVER%' -TimeoutSec 3 -UseBasicParsing } catch { $null }; if ($response) { exit 0 } else { exit 1 }"
if %errorLevel% neq 0 (
    echo [!] WARNING: Cannot connect to server at %NS_SERVER%
    echo [!] Make sure:
    echo     1. Server is running
    echo     2. Firewall allows port 8001
    echo     3. IP address is correct
    echo.
    choice /C YN /M "Continue anyway?"
    if errorlevel 2 exit /b 1
)

echo [+] Starting NetSentinel Agent...
echo [+] Press Ctrl+C to stop
echo.

REM Run agent
python agent\agent.py

echo.
echo Agent stopped.
pause
