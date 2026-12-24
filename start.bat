@echo off
rem Обычный запуск интерфейса двойным щелчком (в том числе на чужом компьютере).
rem Первый запуск создаёт окружение .venv и ставит зависимости, это 5-15 минут и около 2 ГБ.
rem Без обученной модели (её нет в репозитории) проверка идёт только правилами.
chcp 65001 >nul
cd /d "%~dp0"
if exist ".venv\Scripts\streamlit.exe" goto run
echo Первый запуск: создаю окружение .venv и ставлю зависимости. Это займёт 5-15 минут.
py -3.12 -m venv .venv 2>nul || py -3.11 -m venv .venv 2>nul || py -3 -m venv .venv 2>nul || python -m venv .venv
if not exist ".venv\Scripts\python.exe" (
  echo Не найден Python. Установите Python 3.12 с python.org и запустите этот файл снова.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
  echo Не удалось поставить зависимости: нужен интернет. Запустите этот файл снова.
  pause
  exit /b 1
)
:run
rem Если модель эмбеддингов лежит в проекте (models\hf, так бывает после переноса на другой компьютер),
rem берём её оттуда, а не из общего кэша пользователя.
if exist "%~dp0models\hf" set "HF_HUB_CACHE=%~dp0models\hf"
if "%MCP_CHECK_PORT%"=="" set "MCP_CHECK_PORT=8501"
netstat -ano | findstr /r /c:":%MCP_CHECK_PORT% .*LISTENING" >nul
if not errorlevel 1 (
  echo Порт %MCP_CHECK_PORT% уже занят: похоже, сервис уже запущен в другом окне.
  echo Откройте в браузере http://localhost:%MCP_CHECK_PORT% или закройте то окно и запустите этот файл снова.
  pause
  exit /b 1
)
echo Через несколько секунд интерфейс откроется в браузере: http://localhost:%MCP_CHECK_PORT%
echo Окно не закрывайте, пока работаете. Остановить: Ctrl+C.
rem Браузер открываем сами через 5 секунд, когда сервер успеет запуститься.
rem Streamlit остаётся в режиме headless: так он не задаёт вопросов при первом запуске.
if not "%MCP_CHECK_NO_BROWSER%"=="1" start "" /min cmd /c "timeout /t 5 /nobreak >nul & start http://localhost:%MCP_CHECK_PORT%"
".venv\Scripts\streamlit.exe" run app.py --server.port %MCP_CHECK_PORT% --server.headless true
