@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\activate.bat" (
  echo ERROR: .venv not found. Create/activate the project virtual environment first.
  exit /b 1
)
call ".venv\Scripts\activate.bat"
echo Ingesting active normalized Sysmon dataset into Neo4j...
python -m graph.graph_builder
if errorlevel 1 (
  echo ERROR: ingestion failed. Review the Python traceback above.
  exit /b 1
)
echo Ingestion completed. Existing historical graph data was not deleted.
endlocal
