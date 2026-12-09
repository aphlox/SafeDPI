@echo off
rem Build bin\SafeDPI-<version>.msi with WiX 5 (dotnet tool install --global wix --version 5.0.2)
setlocal
set VERSION=1.0.0
set DOMAINS=discord.com,discord.gg,discordapp.com,discordapp.net,discord.media,discord.co,discordcdn.com,discord.new,dis.gd,discordstatus.com
cd /d "%~dp0"
wix extension add -g WixToolset.Util.wixext/5.0.2 >nul 2>nul
wix build SafeDPI.wxs -arch x64 -ext WixToolset.Util.wixext -d Version=%VERSION% -d Domains=%DOMAINS% -o ..\bin\SafeDPI-%VERSION%.msi || exit /b 1
echo msi ok: bin\SafeDPI-%VERSION%.msi
