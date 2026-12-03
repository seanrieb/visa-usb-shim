@echo off
setlocal
cd /d "%~dp0"
where cl >nul 2>&1 || (echo Run from an x64 Visual Studio Developer Command Prompt. & exit /b 1)
cl /nologo /W4 /O2 /MT /LD visa_proxy.c /link /MACHINE:X64 /DEF:visa_proxy.def /OUT:visa64.dll
if errorlevel 1 exit /b 1
dumpbin /headers visa64.dll | findstr /i "machine"
dumpbin /exports visa64.dll
