param(
    [string]$Gxx = "C:\msys64\mingw64\bin\g++.exe",
    [string]$Out = "$PSScriptRoot\..\vers1on.dll"
)

& $Gxx -O2 -std=c++20 -shared -static -static-libgcc -static-libstdc++ `
    "$PSScriptRoot\..\src\version_proxy.cpp" "$PSScriptRoot\..\src\version.def" `
    -o $Out -luser32 -lgdi32 -lshell32 -lole32

if ($LASTEXITCODE -eq 0) {
    Write-Host "Build OK -> $Out"
} else {
    exit $LASTEXITCODE
}
