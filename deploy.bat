@echo off
setlocal
cd /d "%~dp0"

echo ========================================
echo          ORBIT MESSENGER DEPLOY
echo ========================================

where node >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Node.js is not installed. Install Node.js 22.16 or newer first.
  echo https://nodejs.org/
  pause
  exit /b 1
)
node -e "const [a,b]=process.versions.node.split('.').map(Number);if(a<22||(a===22&&b<16))process.exit(1)"
if errorlevel 1 (
  echo [ERROR] ORBIT requires Node.js 22.16 or newer.
  echo Update Node.js from https://nodejs.org/
  pause
  exit /b 1
)

where railway >nul 2>&1
if errorlevel 1 (
  echo Installing Railway CLI...
  call npm install -g @railway/cli
  if errorlevel 1 (
    echo [ERROR] Could not install Railway CLI.
    pause
    exit /b 1
  )
)

echo.
echo Deploying ORBIT. Railway may open a browser for sign-in.
call railway up -y
if errorlevel 1 (
  echo.
  echo [ERROR] Deployment did not complete. Check the terminal output above.
  pause
  exit /b 1
)

echo.
echo Generating public Railway domain...
call railway domain
if errorlevel 1 (
  echo [INFO] Domain was not generated automatically. Use Service Settings -^> Networking -^> Generate Domain.
)

echo.
echo DEPLOY UPLOADED.
echo IMPORTANT: In Railway, attach a Volume to this service with Mount Path: /data.
echo Do this BEFORE sending real messages, otherwise data may be lost on redeploy.
echo.
pause
