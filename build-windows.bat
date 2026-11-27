@echo off
setlocal
echo [WirePulse] Compilando binario nativo estatico para Windows x64 (MSVC /MT)...
rc /nologo /fo wirepulse.res src\platform\win32\wirepulse.rc || exit /b 1
cl /nologo /O2 /W4 /WX /MT /GS /sdl /D_CRT_SECURE_NO_WARNINGS /DUNICODE /D_UNICODE ^
  src\domain\wg_profile.c ^
  src\platform\win32\curve25519.c ^
  src\platform\win32\wfp_killswitch.c ^
  src\platform\win32\wg_win32.c ^
  src\platform\win32\warp_win32.c ^
  src\platform\win32\gui_win32.c ^
  wirepulse.res ^
  /Fe:wirepulse.exe ^
  /link /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA ^
  user32.lib gdi32.lib comctl32.lib comdlg32.lib advapi32.lib ws2_32.lib iphlpapi.lib winhttp.lib bcrypt.lib fwpuclnt.lib rpcrt4.lib || exit /b 1
echo [WirePulse] Listo: wirepulse.exe (coloca wireguard.dll de wireguard-nt amd64 en la misma carpeta).

