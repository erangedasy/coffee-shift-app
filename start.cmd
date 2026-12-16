@echo off
rem Starts the schedule server. Open http://localhost:3000 in the browser.
cd /d "%~dp0"
node server.js
pause
