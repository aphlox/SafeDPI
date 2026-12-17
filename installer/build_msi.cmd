@echo off
rem Build bin\SafeDPI-<version>.msi (service + tray + WinpkFilter driver) with WiX 5
rem   dotnet tool install --global wix --version 5.0.2
setlocal
set DOMAINS=discord.com,discord.gg,discordapp.com,discordapp.net,discord.media,discord.co,discordcdn.com,discord.new,dis.gd,discordstatus.com
set NDIS_TAG=v3.6.2
set NDIS_MSI=Windows.Packet.Filter.3.6.2.1.x64.msi
set NDIS_SHA256=9C388C0B7F189F7FA98720BAE2CAECF7D64F30910838B80B438ECF8956B8502C
cd /d "%~dp0"
set /p VERSION=<..\VERSION
wix extension add -g WixToolset.Util.wixext/5.0.2 >nul 2>nul

rem driver files are taken unmodified from NT KERNEL's official package (not kept in this repository)
if not exist deps mkdir deps
if not exist deps\%NDIS_MSI% powershell -NoProfile -Command "$ProgressPreference='SilentlyContinue'; Invoke-WebRequest https://github.com/wiresock/ndisapi/releases/download/%NDIS_TAG%/%NDIS_MSI% -OutFile deps\%NDIS_MSI% -UseBasicParsing" || exit /b 1
powershell -NoProfile -Command "if ((Get-FileHash deps\%NDIS_MSI%).Hash -ne '%NDIS_SHA256%') { Write-Host 'driver MSI: wrong SHA256'; exit 1 }" || exit /b 1
if exist deps\x rmdir /s /q deps\x
wix msi decompile deps\%NDIS_MSI% -x deps\x -o deps\ndis.wxs >nul || exit /b 1

wix build SafeDPI.wxs -arch x64 -ext WixToolset.Util.wixext -d Version=%VERSION% -d Domains=%DOMAINS% -d DriverDir=deps\x\File -o ..\bin\SafeDPI-%VERSION%.msi || exit /b 1
echo ok: bin\SafeDPI-%VERSION%.msi
