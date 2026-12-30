@echo off
setlocal
cd /d "%~dp0"

set "EXE=%~dp0phoenix_patcher.exe"
set "IMGUI=%~dp0..\vendor\imgui"

:: Locate MinGW-w64 g++
set "GXX="
if exist "C:\msys64\mingw64\bin\g++.exe" set "GXX=C:\msys64\mingw64\bin\g++.exe"
if "%GXX%"=="" if exist "C:\msys64\ucrt64\bin\g++.exe" set "GXX=C:\msys64\ucrt64\bin\g++.exe"
if "%GXX%"=="" if exist "C:\mingw64\bin\g++.exe" set "GXX=C:\mingw64\bin\g++.exe"
if "%GXX%"=="" (
    for /f "delims=" %%I in ('where g++ 2^>nul') do set "GXX=%%I"
)

if exist "%EXE%" goto :launch

if "%GXX%"=="" (
    echo [ERROR] MinGW-w64 g++ not found.
    echo Install MSYS2 (https://www.msys2.org/) and run: pacman -S mingw-w64-x86_64-gcc
    pause
    exit /b 1
)

echo [BUILD] Compiling Dear ImGui DX11 patcher from source...
for %%D in ("%GXX%") do set "PATH=%%~dpD;%PATH%"
"%GXX%" -O2 -std=c++20 -mwindows ^
    -I"%IMGUI%" ^
    "%~dp0imgui_patcher.cpp" ^
    "%IMGUI%\imgui.cpp" ^
    "%IMGUI%\imgui_draw.cpp" ^
    "%IMGUI%\imgui_tables.cpp" ^
    "%IMGUI%\imgui_widgets.cpp" ^
    "%IMGUI%\imgui_impl_win32.cpp" ^
    "%IMGUI%\imgui_impl_dx11.cpp" ^
    -o "%EXE%" ^
    -ld3d11 -ld3dcompiler -ldxgi -ldwmapi -lcomdlg32 -lgdi32 -luser32 ^
    -static-libgcc -static-libstdc++ -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic

if errorlevel 1 (
    echo.
    echo [ERROR] Compilation failed! See compiler output above.
    pause
    exit /b 1
)

:launch
start "" "%EXE%"
exit /b 0
