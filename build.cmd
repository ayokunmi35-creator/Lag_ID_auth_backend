@echo off
setlocal
go build -o build\hackathon-backend.exe .
if "%~1"=="run" (build\hackathon-backend.exe)
endlocal
