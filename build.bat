@echo off
chcp 65001 >nul
rem 可选：打包成单文件 exe（产物在 dist\RAR5Recovery.exe）
rem 注意：仍需目标机自带 hashcat / rar2john，本工具只是外壳。

cd /d "%~dp0"
python -m pip install --upgrade pyinstaller || goto :err

python -m PyInstaller ^
  --noconfirm --clean ^
  --onefile ^
  --name RAR5Recovery ^
  --add-data "web;web" ^
  --hidden-import server.http_api ^
  app.py || goto :err

echo.
echo 打包完成: dist\RAR5Recovery.exe
pause
exit /b 0

:err
echo.
echo 打包失败。
pause
exit /b 1
