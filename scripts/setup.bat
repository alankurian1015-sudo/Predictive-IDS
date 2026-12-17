@echo off
cd /d "%~dp0\.."
if not exist .venv-pids (
  echo Creating the virtual environment in .venv-pids...
  py -3.12 -m venv .venv-pids 2>nul || python -m venv .venv-pids || (echo Could not create it. Is Python 3.12 installed? & pause & exit /b 1)
)
call .venv-pids\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt || (echo Installation failed. See the messages above. & pause & exit /b 1)
echo.
echo Setup finished. Put your files in models\ and data\, then run scripts\check.bat and scripts\run.bat.
pause