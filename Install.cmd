@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto deps
where py >nul 2>nul
if errorlevel 1 goto fallback
py -3.11 -m venv .venv && goto deps
:fallback
python -m venv .venv || goto fail
:deps
".venv\Scripts\python.exe" -m pip install --only-binary=:all: -r requirements.txt || goto fail
".venv\Scripts\python.exe" -c "import router" || goto fail
where codex >nul 2>nul || goto manual
call codex mcp get mikrotik-local >nul 2>nul
if not errorlevel 1 goto manual
call codex mcp add mikrotik-local -- "%CD%\.venv\Scripts\python.exe" "%CD%\router.py" || goto manual
goto setup
:manual
echo Manual registration: see README.txt
echo Command: "%CD%\.venv\Scripts\python.exe"
echo Argument: "%CD%\router.py"
pause
:setup
call Setup.cmd
exit /b
:fail
echo Install failed. Check Python 3.11 x64 and Internet access.
pause
exit /b 1
