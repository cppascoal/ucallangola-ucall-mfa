@echo off
rem Compila o Credential Provider (x64) com o Visual Studio Build Tools.
setlocal
set "VSINSTALLER=C:\Program Files (x86)\Microsoft Visual Studio\Installer"
set "PATH=%VSINSTALLER%;%PATH%"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
  echo ERRO: vcvars64 falhou.
  exit /b 1
)
cd /d "%~dp0"
cl /nologo /LD /W4 /EHsc /O2 ucall_mfa_cp.cpp /Fe:ucall_mfa_cp.dll /link /DEF:ucall_mfa_cp.def
if errorlevel 1 (
  echo ERRO na compilacao.
  exit /b 1
)
echo Compilado: %~dp0ucall_mfa_cp.dll
endlocal
