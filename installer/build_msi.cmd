@echo off
rem Build bin\SafeDPI-<version>.msi and bin\SafeDPI-Setup-<version>.exe with WiX 5
rem   dotnet tool install --global wix --version 5.0.2
setlocal
set VERSION=1.0.2
set DOMAINS=discord.com,discord.gg,discordapp.com,discordapp.net,discord.media,discord.co,discordcdn.com,discord.new,dis.gd,discordstatus.com
set NDIS_TAG=v3.6.2
set NDIS_MSI=Windows.Packet.Filter.3.6.2.1.x64.msi
cd /d "%~dp0"
wix extension add -g WixToolset.Util.wixext/5.0.2 >nul 2>nul
wix extension add -g WixToolset.BootstrapperApplications.wixext/5.0.2 >nul 2>nul

rem the WinpkFilter MSI is only needed at build time (for its hash); setup.exe downloads it from GitHub
if not exist deps mkdir deps
if not exist deps\%NDIS_MSI% powershell -NoProfile -Command "Invoke-WebRequest https://github.com/wiresock/ndisapi/releases/download/%NDIS_TAG%/%NDIS_MSI% -OutFile deps\%NDIS_MSI% -UseBasicParsing" || exit /b 1

wix build SafeDPI.wxs -arch x64 -ext WixToolset.Util.wixext -d Version=%VERSION% -d Domains=%DOMAINS% -o ..\bin\SafeDPI-%VERSION%.msi || exit /b 1
wix build Bundle.wxs -arch x64 -ext WixToolset.Util.wixext -ext WixToolset.BootstrapperApplications.wixext -d Version=%VERSION% -d NdisTag=%NDIS_TAG% -d NdisMsi=%NDIS_MSI% -o ..\bin\SafeDPI-Setup-%VERSION%.exe || exit /b 1
echo ok: bin\SafeDPI-%VERSION%.msi  bin\SafeDPI-Setup-%VERSION%.exe
