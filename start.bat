@echo off
chcp 65001 >nul
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] 建立 Python 虛擬環境...
    python -m venv .venv
)

echo [2/3] 安裝 / 更新相依套件...
.venv\Scripts\pip.exe install -q -r requirements.txt

if not exist ".env" (
    copy .env.example .env >nul
    echo.
    echo 已建立 .env 範本，請先編輯 .env 填入 TELEGRAM_BOT_TOKEN 與 ALLOWED_USER_IDS 後再重跑一次 start.bat！
    pause
    exit /b 1
)

echo [3/3] 啟動 Antigravity Telegram ACP Gateway...
.venv\Scripts\python.exe bot.py
pause
