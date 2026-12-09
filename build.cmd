@echo off
rem Build SafeDPI with the Visual Studio C++ x64 toolset
setlocal
set VSDIR=C:\Program Files\Microsoft Visual Studio\18\Community
if not exist "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" set VSDIR=C:\Program Files\Microsoft Visual Studio\2022\Community
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0"
if not exist bin mkdir bin
cl /nologo /std:c++17 /O2 /EHsc /MT /W3 /DUNICODE /D_UNICODE /D_LIB /D_WINSOCK_DEPRECATED_NO_WARNINGS /D_CRT_SECURE_NO_WARNINGS ^
   /Fo:bin\ /Fe:bin\safedpi.exe safedpi.cpp ndis\ndisapi\ndisapi.cpp ^
   /link ws2_32.lib iphlpapi.lib advapi32.lib setupapi.lib
