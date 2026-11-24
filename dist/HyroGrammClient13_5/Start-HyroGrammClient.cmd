@echo off
set /p HYRO_HOST=Enter HONOR Tailscale IPv4 (100.x.y.z): 
set "HYRO_SERVER_URL=http://%HYRO_HOST%:8080"
cd /d "%~dp0"
start "" "HyroGrammClient.exe"
