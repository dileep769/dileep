@echo off
setlocal
cd /d "%~dp0"
set "QS_ORIGINAL=%USERPROFILE%\Downloads\QuantumShield-Starter\QuantumShield-Starter"
set "WSLENV=QS_ORIGINAL/p:%WSLENV%"
wsl.exe bash ./launch.sh benchmark
if errorlevel 1 echo Check the error above. See START-HERE.txt for setup help.
pause
