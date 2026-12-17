@echo off
rem Build SafeDPI (service) and SafeDPI tray with the Visual Studio C++ x64 toolset
setlocal
set VSDIR=C:\Program Files\Microsoft Visual Studio\18\Community
if not exist "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" set VSDIR=C:\Program Files\Microsoft Visual Studio\2022\Community
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>nul || exit /b 1
cd /d "%~dp0"
set /p VERSION=<VERSION
if not exist bin\obj mkdir bin\obj
set CFLAGS=/nologo /std:c++17 /O2 /EHsc /MT /W3 /utf-8 /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS
cl %CFLAGS% /D_LIB /D_WINSOCK_DEPRECATED_NO_WARNINGS /Fo:bin\obj\ /Fe:bin\safedpi.exe safedpi.cpp ndis\ndisapi\ndisapi.cpp ^
   /link ws2_32.lib iphlpapi.lib advapi32.lib setupapi.lib || exit /b 1
cl %CFLAGS% /Fo:bin\obj\ /Fe:bin\safedpi-tray.exe /DSAFEDPI_VERSION=%VERSION% tray\safedpi_tray.cpp /link /SUBSYSTEM:WINDOWS || exit /b 1
echo build ok
