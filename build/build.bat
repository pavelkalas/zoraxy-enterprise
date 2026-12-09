@echo off
setlocal
chcp 65001 >nul
title Zoraxy - offline image build

set "REPO=%~dp0.."
for %%I in ("%REPO%") do set "REPO=%%~fI"

echo.
echo  ================================================
echo   Zoraxy - build image bez Docker daemonu
echo  ================================================
echo   Repo: %REPO%
echo   Image: zoraxy-multi:latest (linux/amd64)
echo.

wsl --cd "%REPO%" -u root -- bash build/build-no-docker.sh
if errorlevel 1 (
    echo.
    echo  CHYBA: sestaveni selhalo. Podrobnosti jsou vyse.
    pause
    exit /b 1
)

echo.
echo  Hotovo: build\output\zoraxy-multi.tar
echo  Na cilovem serveru: docker load -i zoraxy-multi.tar
echo.
pause
