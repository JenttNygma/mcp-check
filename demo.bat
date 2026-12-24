@echo off
rem Запуск для показа (демо). Двойной щелчок по файлу.
rem Каждый запуск берёт свежую копию реестра в data\demo.db: репетиции не портят показ,
rem а настоящий реестр data\registry.db не меняется.
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\streamlit.exe" (
  echo Не найдено окружение .venv. Запустите сначала start.bat: он поставит зависимости.
  pause
  exit /b 1
)
if "%MCP_CHECK_PORT%"=="" set "MCP_CHECK_PORT=8501"
rem Сначала порт: если показ уже идёт в другом окне, его базу трогать нельзя.
netstat -ano | findstr /r /c:":%MCP_CHECK_PORT% .*LISTENING" >nul
if not errorlevel 1 (
  echo Порт %MCP_CHECK_PORT% уже занят: похоже, сервис уже запущен в другом окне.
  echo Откройте в браузере http://localhost:%MCP_CHECK_PORT% или закройте то окно и запустите этот файл снова.
  pause
  exit /b 1
)
if exist "data\registry.db" (
  copy /y "data\registry.db" "data\demo.db" >nul
  echo Реестр для показа: свежая копия data\registry.db
) else (
  if exist "data\demo.db" del "data\demo.db"
  echo Реестра data\registry.db нет: показ начнётся с пустого реестра.
)
set "MCP_CHECK_DB=%~dp0data\demo.db"
rem Если модель эмбеддингов лежит в проекте (models\hf, так бывает после переноса на другой компьютер),
rem берём её оттуда, а не из общего кэша пользователя.
if exist "%~dp0models\hf" set "HF_HUB_CACHE=%~dp0models\hf"
rem Без интернета: модель эмбеддингов берётся только из локального кэша.
set "HF_HUB_OFFLINE=1"
echo Через несколько секунд интерфейс откроется в браузере: http://localhost:%MCP_CHECK_PORT%
echo Это окно не закрывайте, пока идёт показ. Остановить: Ctrl+C.
rem Браузер открываем сами через 5 секунд, когда сервер успеет запуститься.
rem Streamlit остаётся в режиме headless: так он не задаёт вопросов при первом запуске.
if not "%MCP_CHECK_NO_BROWSER%"=="1" start "" /min cmd /c "timeout /t 5 /nobreak >nul & start http://localhost:%MCP_CHECK_PORT%"
".venv\Scripts\streamlit.exe" run app.py --server.port %MCP_CHECK_PORT% --server.headless true
