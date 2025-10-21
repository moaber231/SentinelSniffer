@echo off
REM run_sniffer.bat <interface>
if "%~1" == "" (
echo Usage: run_sniffer.bat ^<interface^>
echo Example: run_sniffer.bat Ethernet
exit /b 1
)


set INTERFACE=%1
if not exist .venv\Scripts\activate.bat (
echo Virtual environment not found. Run create_venv.ps1 first.
exit /b 1
)


call .venv\Scripts\activate.bat
python Sniffer.py %INTERFACE%


REM deactivate when done
call .venv\Scripts\deactivate.bat