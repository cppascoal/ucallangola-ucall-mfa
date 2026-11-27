@echo off
rem Gera ucall-mfa-agente-setup.exe (instalador do agente, com a DLL e o script embutidos).
rem Pré-requisitos: ucall_mfa_cp.dll compilado (build.bat) e PyInstaller (pip install pyinstaller).
setlocal
cd /d "%~dp0"
if not exist ucall_mfa_cp.dll (
  echo ERRO: ucall_mfa_cp.dll nao existe. Execute build.bat primeiro.
  exit /b 1
)
python -m PyInstaller --noconfirm --onefile --uac-admin --name ucall-mfa-agente-setup ^
  --add-data "%CD%\ucall_mfa_cp.dll;." --add-data "%CD%\install-ucall-mfa.ps1;." ^
  --distpath "%CD%\dist" --workpath "%CD%\build" --specpath "%CD%\build" agent_installer.py
if errorlevel 1 (
  echo ERRO no PyInstaller.
  exit /b 1
)
copy /y "%CD%\dist\ucall-mfa-agente-setup.exe" "%CD%\ucall-mfa-agente-setup.exe" >nul
echo Gerado: %CD%\ucall-mfa-agente-setup.exe
endlocal
