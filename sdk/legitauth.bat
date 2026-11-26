@echo off
:: ============================================================================
:: 🛡️ LegitAuth Official Windows Batch Script SDK (v2.5)
:: Native Windows Command Prompt (.bat / .cmd) Key & User Licensing
:: Zero Dependencies (Uses native Windows curl & PowerShell JSON parser)
:: ============================================================================
setlocal enabledelayedexpansion

:: --- APPLICATION CREDENTIALS (FROM YOUR CREATOR DASHBOARD) ---
set "APP_NAME=MyConsoleTool"
set "OWNER_ID=1"
set "APP_SECRET=your_app_secret_here"
set "API_URL=https://legitauth.site/api/client"

:: --- GENERATE HARDWARE ID (WINDOWS MACHINE GUID) ---
for /f "tokens=3" %%a in ('reg query "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography" /v MachineGuid 2^>nul') do (
    set "HWID=%%a"
)
if "%HWID%"=="" set "HWID=%COMPUTERNAME%_%USERNAME%"

cls
echo =======================================================
echo          %APP_NAME% - LegitAuth System
echo =======================================================
echo [1] Login with Username and Password
echo [2] Login with Single-Use License Key
echo [3] Register New Account
echo =======================================================
set /p "CHOICE=Select an option (1-3): "

if "%CHOICE%"=="1" goto :DO_LOGIN
if "%CHOICE%"=="2" goto :DO_LICENSE
if "%CHOICE%"=="3" goto :DO_REGISTER
goto :EOF

:DO_LOGIN
set /p "USER=Enter Username: "
set /p "PASS=Enter Password: "
echo [*] Contacting LegitAuth server...

set "JSON_PAYLOAD={\"owner_id\":\"%OWNER_ID%\",\"secret\":\"%APP_SECRET%\",\"app_name\":\"%APP_NAME%\",\"username\":\"%USER%\",\"password\":\"%PASS%\",\"hwid\":\"%HWID%\"}"
goto :EXECUTE_POST_LOGIN

:DO_LICENSE
set /p "KEY=Enter License Key: "
echo [*] Contacting LegitAuth server...

set "JSON_PAYLOAD={\"owner_id\":\"%OWNER_ID%\",\"secret\":\"%APP_SECRET%\",\"app_name\":\"%APP_NAME%\",\"license_key\":\"%KEY%\",\"hwid\":\"%HWID%\"}"
goto :EXECUTE_POST_LOGIN

:DO_REGISTER
set /p "USER=Enter New Username: "
set /p "PASS=Enter New Password: "
set /p "KEY=Enter License Key: "
echo [*] Registering account...

set "JSON_PAYLOAD={\"owner_id\":\"%OWNER_ID%\",\"secret\":\"%APP_SECRET%\",\"app_name\":\"%APP_NAME%\",\"username\":\"%USER%\",\"password\":\"%PASS%\",\"license_key\":\"%KEY%\",\"hwid\":\"%HWID%\"}"
curl -s -X POST "%API_URL%/register" -H "Content-Type: application/json" -H "User-Agent: LegitAuth-Batch/2.5" -d "%JSON_PAYLOAD%" > "%TEMP%\legitauth_resp.json"
goto :PROCESS_RESPONSE

:EXECUTE_POST_LOGIN
curl -s -X POST "%API_URL%/login" -H "Content-Type: application/json" -H "User-Agent: LegitAuth-Batch/2.5" -d "%JSON_PAYLOAD%" > "%TEMP%\legitauth_resp.json"

:PROCESS_RESPONSE
findstr /i "\"success\":true" "%TEMP%\legitauth_resp.json" >nul
if %ERRORLEVEL% equ 0 (
    echo.
    echo [SUCCESS] Authentication approved! Welcome to %APP_NAME%!
    del "%TEMP%\legitauth_resp.json" 2>nul
    echo.
    :: Place your protected script routines here:
    pause
    exit /b 0
) else (
    echo.
    echo [ERROR] Authentication rejected by server:
    type "%TEMP%\legitauth_resp.json"
    del "%TEMP%\legitauth_resp.json" 2>nul
    echo.
    pause
    exit /b 1
)
