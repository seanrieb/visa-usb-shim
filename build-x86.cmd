@echo off
setlocal
cd /d "%~dp0"
where cl >nul 2>&1 || (echo Run from an x86-targeting Visual Studio Developer Command Prompt. & exit /b 1)
cl /nologo /W4 /O2 /MT /LD visa_proxy.c /link /MACHINE:X86 /DEF:visa_proxy_x86.def /OUT:visa32.dll
if errorlevel 1 exit /b 1
dumpbin /headers visa32.dll | findstr /i "machine"
dumpbin /exports visa32.dll
