@echo off
setlocal enabledelayedexpansion

echo ============================================================
echo   Building lan-transfer.exe (Windows amd64, Standalone)
echo ============================================================

set "GO_BIN=go"
where go >nul 2>&1
if errorlevel 1 (
    if exist "C:\Program Files\Go\bin\go.exe" (
        set "GO_BIN=C:\Program Files\Go\bin\go.exe"
    ) else if exist "%LOCALAPPDATA%\Programs\Go\bin\go.exe" (
        set "GO_BIN=%LOCALAPPDATA%\Programs\Go\bin\go.exe"
    ) else (
        echo [ERROR] Go compiler not found in PATH.
        echo Please install Go from https://go.dev/dl/ and try again.
        exit /b 1
    )
)

set "GOOS=windows"
set "GOARCH=amd64"
set "CGO_ENABLED=0"

"%GO_BIN%" build -trimpath -ldflags="-s -w" -o lan-transfer.exe .
if errorlevel 1 (
    echo [ERROR] Build failed!
    exit /b 1
)

for %%I in (lan-transfer.exe) do set "SIZE=%%~zI"
echo.
echo [OK] Build succeeded: lan-transfer.exe (%SIZE% bytes)
echo You can copy lan-transfer.exe to any Windows x64 PC and run it directly.
endlocal
