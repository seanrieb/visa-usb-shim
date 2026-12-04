$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if ($env:VSCMD_ARG_TGT_ARCH -ne "x86") {
    throw "Initialize Visual Studio Developer PowerShell targeting x86."
}
& cl.exe /nologo /W4 /O2 /MT /LD visa_remote.c /link /MACHINE:X86 /DEF:visa_proxy_x86.def /OUT:visa32.dll
if ($LASTEXITCODE -ne 0) { throw "Compilation failed: $LASTEXITCODE" }
& dumpbin.exe /headers visa32.dll | Select-String "machine"
& dumpbin.exe /exports visa32.dll
