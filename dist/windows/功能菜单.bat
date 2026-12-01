@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

title misc_killer_picsteg_rs - Function Menu
set "EXE=misc_killer_picsteg_rs.exe"
set "IMG_DIR=images"
set "OUT_DIR=results"

if not exist "%EXE%" (
    echo [ERROR] %EXE% not found. Please fully extract the package.
    pause < nul
    exit /b 1
)
if not exist "%IMG_DIR%" mkdir "%IMG_DIR%"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

:menu
cls
echo ============================================================
echo            Image Steganography Tool - Function Menu
echo ============================================================
echo.
echo  [1]  Full analyze pipeline (metadata/strings/carve/IHDR/LSB/chi-square/PNG audit)
echo  [2]  LSB stego detection (PNG/BMP, auto combos)
echo  [3]  LSB chi-square statistical attack (PNG/BMP)
echo  [4]  Plaintext strings scan (ASCII / UTF-16LE)
echo  [5]  Metadata check (EXIF/XMP/COM etc.)
echo  [6]  File carving / separation (embedded or appended files)
echo  [7]  PNG width/height CRC brute force
echo  [8]  PNG structural integrity audit (CRC/order/IEND trailing)
echo  [9]  Bit-plane visualization export (black/white PNG)
echo  [10] Camouflage hidden-file recovery (PNG trailing data)
echo  [11] wbStego payload extract (plain/encrypted/legacy/even, BMP/PNG)
echo  [12] wbStego password dictionary crack
echo  [13] JPEG JSteg extraction (DCT-domain LSB)
echo  [14] F5 extraction (known password, default abc123)
echo  [15] F5 password dictionary crack
echo  [16] steghide password dictionary crack
echo  [17] steghide full extraction (known password)
echo  [18] JPEG DCT-domain blind detection (F5/steghide heuristic)
echo  [19] stegpy payload extract (PNG/BMP/JPEG/GIF/WebP/WAV, optional password)
echo  [20] OutGuess payload extract (JPEG/PNM, key/ECC, 1st/2nd dataset)
echo   [0] Exit
echo ============================================================
set /p choice=Enter option number and press Enter:

if "%choice%"=="0" exit /b 0

rem List available images
echo.
echo Images in "%IMG_DIR%":
set /a hasimg=0
for /r "%IMG_DIR%" %%f in (*.png *.bmp *.jpg *.jpeg *.ppm *.pgm *.pnm) do (
    if exist "%%~f" (
        echo     %%~nxf
        set /a hasimg=1
    )
)
if %hasimg%==0 echo     (empty - put images into the images folder first)
set /p img=Enter image file name (with extension):
set "IMGPATH=%IMG_DIR%\%img%"
if not exist "%IMGPATH%" (
    echo [ERROR] File not found: %IMGPATH%
    pause < nul
    goto menu
)

rem Image base name for output files
for %%n in ("%IMGPATH%") do set "BASE=%%~nn"

echo.

if "%choice%"=="1"  "%EXE%" --analyze "%IMGPATH%"
if "%choice%"=="2"  "%EXE%" --lsb "%IMGPATH%"
if "%choice%"=="3"  "%EXE%" --chi-square "%IMGPATH%"
if "%choice%"=="4"  "%EXE%" --strings-scan "%IMGPATH%"
if "%choice%"=="5"  "%EXE%" --meta "%IMGPATH%"
if "%choice%"=="6"  "%EXE%" --carve --carve-out-dir "%OUT_DIR%\%BASE%_carved" "%IMGPATH%"
if "%choice%"=="7"  "%EXE%" --ihdr-brute "%IMGPATH%"
if "%choice%"=="8"  "%EXE%" --png-audit "%IMGPATH%"
if "%choice%"=="9"  goto bitplane
if "%choice%"=="10" "%EXE%" --camouflage --camouflage-out "%OUT_DIR%\%BASE%_camouflage.bin" "%IMGPATH%"
if "%choice%"=="11" goto wbstego_extract
if "%choice%"=="12" goto wbstego_crack
if "%choice%"=="13" "%EXE%" --jsteg --jsteg-out "%OUT_DIR%\%BASE%_jsteg.bin" "%IMGPATH%"
if "%choice%"=="14" goto f5_extract
if "%choice%"=="15" goto f5_crack
if "%choice%"=="16" goto steghide_crack
if "%choice%"=="17" goto steghide_extract
if "%choice%"=="18" "%EXE%" --jpeg-stego --stego-out "%OUT_DIR%\%BASE%_dct_report.txt" "%IMGPATH%"
if "%choice%"=="19" goto stegpy_extract
if "%choice%"=="20" goto outguess_extract

echo.
echo [DONE] Output printed above; file outputs are saved in %OUT_DIR%.
pause < nul
goto menu

:bitplane
"%EXE%" --bitplanes --bitplane-out "%OUT_DIR%\%BASE%_bitplanes" "%IMGPATH%"
goto done

:wbstego_extract
set /p pwd=Enter wbStego password (press Enter for none):
if "%pwd%"=="" (
    "%EXE%" --wbstego-extract --wbstego-out "%OUT_DIR%\%BASE%_wbstego.bin" "%IMGPATH%"
) else (
    "%EXE%" --wbstego-extract --wbstego-password "%pwd%" --wbstego-out "%OUT_DIR%\%BASE%_wbstego.bin" "%IMGPATH%"
)
goto done

:wbstego_crack
set /p wl=Enter wordlist path (Enter to use bundled wordlist.txt):
if "%wl%"=="" set "wl=wordlist.txt"
if not exist "%wl%" (
    echo [ERROR] Wordlist not found: %wl%
    pause < nul
    goto menu
)
"%EXE%" --wbstego-crack --wordlist "%wl%" --wbstego-out "%OUT_DIR%\%BASE%_wbstego_plain.bin" "%IMGPATH%"
goto done

:f5_extract
set /p pwd=Enter F5 password (Enter for default abc123):
if "%pwd%"=="" (
    "%EXE%" --f5 --f5-out "%OUT_DIR%\%BASE%_f5.bin" "%IMGPATH%"
) else (
    "%EXE%" --f5 --f5-password "%pwd%" --f5-out "%OUT_DIR%\%BASE%_f5.bin" "%IMGPATH%"
)
goto done

:f5_crack
set /p wl=Enter wordlist path (Enter to use bundled wordlist.txt):
if "%wl%"=="" set "wl=wordlist.txt"
if not exist "%wl%" (
    echo [ERROR] Wordlist not found: %wl%
    pause < nul
    goto menu
)
"%EXE%" --f5-crack --wordlist "%wl%" --f5-out "%OUT_DIR%\%BASE%_f5_plain.bin" "%IMGPATH%"
goto done

:steghide_crack
set /p wl=Enter wordlist path (Enter to use bundled wordlist.txt):
if "%wl%"=="" set "wl=wordlist.txt"
if not exist "%wl%" (
    echo [ERROR] Wordlist not found: %wl%
    pause < nul
    goto menu
)
"%EXE%" --steghide-crack --wordlist "%wl%" "%IMGPATH%"
goto done

:steghide_extract
set /p pwd=Enter steghide password:
if "%pwd%"=="" (
    echo [ERROR] steghide full extraction requires a password.
    pause < nul
    goto menu
)
"%EXE%" --steghide-extract --steghide-password "%pwd%" --crack-out "%OUT_DIR%\%BASE%_steghide.bin" "%IMGPATH%"
goto done

:stegpy_extract
set /p pwd=Enter stegpy password (press Enter for none):
if "%pwd%"=="" (
    "%EXE%" --stegpy --stegpy-out "%OUT_DIR%\%BASE%_stegpy.bin" "%IMGPATH%"
) else (
    "%EXE%" --stegpy --stegpy-password "%pwd%" --stegpy-out "%OUT_DIR%\%BASE%_stegpy.bin" "%IMGPATH%"
)
goto done

:outguess_extract
set /p key=Enter OutGuess key (press Enter for default "Default key"):
set /p ecc=Use -e Golay ECC mode? [y/N]:
if "%key%"=="" (
    if /i "%ecc%"=="y" (
        "%EXE%" --outguess --outguess-ecc --outguess-out "%OUT_DIR%\%BASE%_outguess.bin" "%IMGPATH%"
    ) else (
        "%EXE%" --outguess --outguess-out "%OUT_DIR%\%BASE%_outguess.bin" "%IMGPATH%"
    )
) else (
    if /i "%ecc%"=="y" (
        "%EXE%" --outguess --outguess-password "%key%" --outguess-ecc --outguess-out "%OUT_DIR%\%BASE%_outguess.bin" "%IMGPATH%"
    ) else (
        "%EXE%" --outguess --outguess-password "%key%" --outguess-out "%OUT_DIR%\%BASE%_outguess.bin" "%IMGPATH%"
    )
)
goto done

:done
echo.
echo [DONE] Finished. Output files are in %OUT_DIR%.
pause < nul
goto menu
