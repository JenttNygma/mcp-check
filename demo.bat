@echo off
rem Запуск для показа (демо). Двойной щелчок по файлу.
rem Каждый запуск берёт свежую копию реестра в data\demo.db: репетиции не портят показ,
rem а настоящий реестр data\registry.db не меняется.
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\streamlit.exe" (
  echo Не найдено окружение .venv. Установите зависимости: python -m venv .venv, затем .venv\Scripts\pip install -r requirements.txt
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
rem Без интернета: модель эмбеддингов берётся только из локального кэша.
set "HF_HUB_OFFLINE=1"
echo Интерфейс сам откроется в браузере (адрес будет ниже). Это окно не закрывайте, пока идёт показ: остановить - Ctrl+C.
".venv\Scripts\streamlit.exe" run app.py --server.headless false
