@echo off
:: start_ids.bat � starts the full IDS pipeline
:: Run this AFTER setup_services.bat and AFTER confirming
:: VM network is working (ping 192.168.56.1 from Kali)
:: Must be run as Administrator

:: -- Check for Admin privileges ---------------------------------------------
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: Please run this script as Administrator.
    echo Right-click the file and select "Run as administrator"
    pause
    exit /b 1
)

:: -- Set project root (where this .bat file lives) --------------------------
:: %~dp0 gives the full path of the folder containing this .bat file
:: We remove the trailing backslash with :~0,-1
set "PROJECT_ROOT=%~dp0"
set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

echo ============================================
echo        AI-based IDS - Starting Pipeline
echo ============================================
echo Project root: %PROJECT_ROOT%
echo.

:: -- Start CICFlowMeter -----------------------------------------------------
:: Opens in a new window. You must manually:
::   1. Select "VirtualBox Host-Only Ethernet Adapter #2" from the dropdown
::   2. Click Start
echo [1/4] Starting CICFlowMeter...
powershell -Command "Start-Process cmd -ArgumentList '/k cd /d \"%PROJECT_ROOT%\CICFlowMeter\" && java -jar target\CICFlowMeterV3-0.0.4-SNAPSHOT.jar' -Verb RunAs"
echo       CICFlowMeter window opened.
echo       --> Select adapter: VirtualBox Host-Only Ethernet Adapter #2
echo       --> Click Start in the CICFlowMeter window
echo.

:: -- Start File Watcher -----------------------------------------------------
:: Starts immediately � it will wait patiently until CICFlowMeter
:: creates today's CSV file, so no timing issue here
echo [2/4] Starting File Watcher...
start "File Watcher" cmd /k "cd /d "%PROJECT_ROOT%\traffic_collector_data_extraction" && python file_watcher.py"
echo       File watcher running in a new window.
echo.

:: -- Start Flask Backend ----------------------------------------------------
echo [3/4] Starting Flask backend...
start "Flask Backend" cmd /k "cd /d "%PROJECT_ROOT%\backend" && python app.py"
echo       Backend running at http://localhost:5000
echo.

:: -- Start Next.js Frontend -------------------------------------------------
:: npm run dev starts the Next.js development server
:: First time only: if node_modules doesn't exist, install dependencies first
echo [4/4] Starting Next.js frontend...
if not exist "%PROJECT_ROOT%\frontend\node_modules" (
    echo       node_modules not found � installing dependencies first...
    start "Frontend Install" cmd /k "cd /d "%PROJECT_ROOT%\frontend" && npm install && npm run dev"
) else (
    start "Next.js Frontend" cmd /k "cd /d "%PROJECT_ROOT%\frontend" && npm run dev"
)
echo       Frontend starting at http://localhost:3000
echo.

:: -- Open browser -----------------------------------------------------------
:: Wait 5 seconds for Next.js to start before opening browser
echo Waiting 5 seconds for frontend to initialize...
timeout /t 5 /nobreak >nul
start "" "http://localhost:3000"

echo.
echo ============================================
echo   All components started successfully.
echo   
echo   CICFlowMeter  ? select adapter manually
echo   File Watcher  ? http://localhost:5000
echo   Backend API   ? http://localhost:5000
echo   Frontend      ? http://localhost:3000
echo ============================================
echo.
pause