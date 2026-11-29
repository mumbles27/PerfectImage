@echo off
rem Installs or upgrades PerfectImage as a Windows service, with a tray icon.
rem Double-click this file, or run it from a prompt. Windows asks for
rem administrator rights. Unattended: install.cmd --yes [--port 8443]
rem All options: perfectimage.exe setup --help
setlocal
"%~dp0perfectimage.exe" setup --pause %*
exit /b %errorlevel%
