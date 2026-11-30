@echo off
REM =========================================
REM NetSentinel Distributed Server Launcher
REM Use this for multi-agent deployments
REM =========================================

echo.
echo =========================================
echo NetSentinel Distributed Server
echo =========================================
echo.

REM Set fixed keys for distributed mode
REM IMPORTANT: Change these to your own secure keys!
set NS_AGENT_KEY=netsentinel_secure_agent_key_12345678901234567890
set NS_ADMIN_KEY=netsentinel_secure_admin_key_09876543210987654321

REM Server listens on all interfaces (0.0.0.0)
set NS_SERVER=http://0.0.0.0:8001

echo [!] DISTRIBUTED MODE
echo [+] Server will accept connections from network
echo [+] Make sure Firewall port 8001 is open
echo.
echo Keys:
echo   Agent Key: %NS_AGENT_KEY:~0,16%...
echo   Admin Key: %NS_ADMIN_KEY:~0,16%...
echo.
echo [!] Share these settings with client agents:
echo.
echo     set NS_SERVER=http://YOUR_IP_HERE:8001
echo     set NS_AGENT_KEY=%NS_AGENT_KEY%
echo.
echo =========================================

REM Get local IP
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4 Address"') do (
    set IP=%%a
    goto :found
)
:found
echo [+] Your IP: %IP%
echo [+] Agents should connect to: http://%IP::=%:8001
echo =========================================
echo.

pause

REM Check for admin privileges
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] WARNING: Not running as Administrator
    echo [!] Network scanning will be limited
    echo.
    timeout /t 3 >nul
)

REM Activate virtual environment if exists
if exist .venv\Scripts\activate.bat (
    call .venv\Scripts\activate.bat
)

REM Start server with uvicorn (listening on all interfaces)
echo Starting NetSentinel Server...
echo.

cd backend
python -m uvicorn main:app --host 0.0.0.0 --port 8001

pause
