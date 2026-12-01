@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

title misc_killer_picsteg_rs - Batch Analyzer (current folder)

set "EXE=misc_killer_picsteg_rs.exe"
set "OUT_DIR=results"
set "REPORT=%OUT_DIR%\batch_report.txt"
set "TMP_OK=%TEMP%\mkb_ok_%RANDOM%.tmp"
set "TMP_FAIL=%TEMP%\mkb_fail_%RANDOM%.tmp"

echo ============================================================
echo     Image Steganography BATCH Analyzer (current folder)
echo ============================================================
echo.

rem ---- Exception guard: core program missing ----
if not exist "%EXE%" (
    echo [ERROR] Core program not found: %EXE%
    echo Please fully extract the release zip and keep this .bat next to the .exe.
    echo.
    pause < nul
    exit /b 1
)

rem ---- Pre-scan images in the CURRENT folder (non-recursive) ----
set /a total=0
for %%f in (*.jpg *.jpeg *.png *.bmp *.webp *.gif *.ppm *.pgm *.pnm) do (
    if exist "%%~ff" set /a total+=1
)

rem ---- Exception guard: no image in current folder ----
if %total%==0 (
    echo [INFO] No image found in the current folder:
    echo        %CD%
    echo Supported formats: jpg jpeg png bmp webp gif ppm pgm pnm
    echo Copy your images into this folder ^(next to this .bat^) and run again.
    echo.
    pause < nul
    exit /b 0
)

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

echo [INFO] Found %total% image^(s^) in: %CD%
echo [INFO] Per-image logs and the final report go to: %OUT_DIR%
echo.

call :ticks t0
set /a done=0
set /a ok=0
set /a fail=0

for %%f in (*.jpg *.jpeg *.png *.bmp *.webp *.gif *.ppm *.pgm *.pnm) do (
    if exist "%%~ff" (
        set /a done+=1
        set /a pending=total-done
        set "name=%%~nxf"
        set "LOG=%OUT_DIR%\%%~nxf_analyze.txt"
        echo [!done!/%total%] !name!   ^(pending: !pending!^)
        "%EXE%" --analyze "%%~ff" > "!LOG!" 2>&1
        set "rc=!errorlevel!"
        if !rc! EQU 0 (
            set /a ok+=1
            echo     [OK]   !name!  -^> !LOG!
            echo !name! -^> !LOG! >> "%TMP_OK%"
        ) else (
            set /a fail+=1
            set "reason=unknown error ^(see log^)"
            rem Last non-empty line of the per-image log is used as the error reason
            for /f "usebackq delims=" %%r in (`findstr /r /c:"." "!LOG!"`) do set "reason=%%r"
            echo     [FAIL] !name!  exit code !rc!  reason: !reason!
            echo !name! ^| exit code !rc! ^| !reason! ^| log: !LOG! >> "%TMP_FAIL%"
        )
        echo            progress: !done!/%total% done, !ok! ok, !fail! failed, !pending! pending
        echo.
    )
)

call :ticks t1
set /a elapsed=t1-t0
if %elapsed% LSS 0 set /a elapsed+=8640000
set /a ecs=elapsed%%100
set /a esec=(elapsed/100)%%60
set /a emin=(elapsed/6000)%%60
set /a ehr=elapsed/360000

rem Locale-independent numeric timestamp ^(avoid GBK %DATE% mojibake on Chinese Windows^)
set "now=%DATE% %TIME%"
for /f "delims=" %%t in ('powershell -NoProfile -Command "Get-Date -Format 'yyyy-MM-dd HH:mm:ss'"') do set "now=%%t"

rem ---- Build the complete report ----
> "%REPORT%" echo ============================================================
>> "%REPORT%" echo  Batch analysis report
>> "%REPORT%" echo ============================================================
>> "%REPORT%" echo Folder       : %CD%
>> "%REPORT%" echo Finished at  : %now%
>> "%REPORT%" echo Total images : %total%
>> "%REPORT%" echo Succeeded    : %ok%
>> "%REPORT%" echo Failed       : %fail%
>> "%REPORT%" echo Elapsed      : %ehr%h %emin%m %esec%.%ecs% s
>> "%REPORT%" echo.
>> "%REPORT%" echo --- Succeeded (%ok%) ---
if exist "%TMP_OK%" (
    for /f "usebackq delims=" %%l in ("%TMP_OK%") do >> "%REPORT%" echo   [OK]   %%l
) else (
    >> "%REPORT%" echo   [none]
)
>> "%REPORT%" echo.
>> "%REPORT%" echo --- Failed (%fail%) ---
if exist "%TMP_FAIL%" (
    for /f "usebackq delims=" %%l in ("%TMP_FAIL%") do >> "%REPORT%" echo   [FAIL] %%l
) else (
    >> "%REPORT%" echo   [none]
)
>> "%REPORT%" echo ============================================================

echo ============================================================
echo  ALL DONE. Total: %total%   Succeeded: %ok%   Failed: %fail%
echo  Elapsed: %ehr%h %emin%m %esec%.%ecs% s
echo ============================================================
echo.
type "%REPORT%"
echo.
echo [INFO] Full report saved: %REPORT%
echo.

del /q "%TMP_OK%" 2>nul
del /q "%TMP_FAIL%" 2>nul

pause < nul
if %fail% GTR 0 exit /b 1
exit /b 0

:ticks
rem Convert %TIME% to centiseconds; output var name passed as %~1
set "tt=%TIME%"
set "td=0"
for /f "tokens=1-4 delims=:., " %%a in ("%tt%") do (
    set /a "%~1=(((%%a*60)+%%b)*60+%%c)*100+%%d"
)
goto :eof
