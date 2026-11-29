@echo off
rem Removes the PerfectImage service, firewall rule, tray icon, Start menu
rem entry and program files. The data directory (database, backups, keys)
rem is kept. Unattended: uninstall.cmd --yes
setlocal
"%~dp0perfectimage.exe" setup --uninstall --pause %*
exit /b %errorlevel%
