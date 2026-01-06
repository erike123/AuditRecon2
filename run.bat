@echo off
REM AuditRecon Quick Launcher for Windows
REM Usage: run.bat [command] [args]

cd /d "%~dp0"

if "%1"=="" (
    python audit_recon.py interactive
) else (
    python audit_recon.py %*
)

pause
