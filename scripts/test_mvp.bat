@echo off
setlocal
cd /d "%~dp0\.."
call ".venv\Scripts\activate.bat"
echo Running MVP unit tests...
python -m unittest tests.unit.test_event_model -v
if errorlevel 1 exit /b 1
echo Compiling upgraded modules...
python -m py_compile graph\event_model.py graph\graph_builder.py graph\investigation.py api\schemas.py api\main.py
if errorlevel 1 exit /b 1
echo All local checks passed.
endlocal
