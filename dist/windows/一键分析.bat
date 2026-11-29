@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

title misc_killer_picsteg_rs - One Click Analyze

set "EXE=misc_killer_picsteg_rs.exe"
set "IMG_DIR=images"
set "OUT_DIR=results"

echo ============================================================
echo        Image Steganography One-Click Analyzer (offline)
echo ============================================================
echo.

if not exist "%EXE%" (
    echo [ERROR] %EXE% not found in current folder.
    echo Please fully extract the zip and keep this .bat next to the .exe.
    echo.
    pause < nul
    exit /b 1
)

if not exist "%IMG_DIR%" mkdir "%IMG_DIR%"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

set /a count=0
for /r "%IMG_DIR%" %%f in (*.png *.bmp *.jpg *.jpeg) do (
    if exist "%%~f" (
        set /a count+=1
        echo [!count!] Analyzing: %%~nxf
        set "out=%OUT_DIR%\%%~nf_analyze.txt"
        "%EXE%" --analyze "%%~f" > "!out!" 2>&1
        if errorlevel 1 (
            echo     [WARN] Errors occurred, see the result file for details.
        ) else (
            echo     [OK] Result saved: !out!
        )
        echo.
    )
)

if %count%==0 (
    echo [INFO] No image found in "%IMG_DIR%" ^(supported: png/bmp/jpg/jpeg^).
    echo Put target images into the "%IMG_DIR%" folder and run this script again.
    echo.
) else (
    echo ============================================================
    echo Done: %count% image^(s^) analyzed. Results are in "%OUT_DIR%".
    echo ============================================================
)
echo.
pause < nul
endlocal
