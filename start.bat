@echo off
chcp 65001 >nul
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Node.js，请先安装 Node.js 18+：https://nodejs.org/
  pause
  exit /b 1
)
echo 正在启动 UAA...
node server.js
pause
