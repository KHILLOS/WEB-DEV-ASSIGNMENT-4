@echo off
cd /d "%~dp0"
where node >nul 2>&1 || (echo Install Node.js 22.13+ first. & pause & exit /b 1)
call npm install || (pause & exit /b 1)
call npm run setup || (pause & exit /b 1)
echo Open http://localhost:5000 once the server reports listening.
call npm start
pause
