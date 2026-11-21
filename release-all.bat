@echo off
rem release-all.bat - commit, version and publish every package of the passport workspace.
rem
rem   release-all.bat                  commit message "peer passport ^0.2", gtr version patch
rem   release-all.bat "message"        another commit message
rem   release-all.bat "message" minor  another bump (patch, minor, major)
rem   set DRY=1 ^& release-all.bat      only show what would be done
rem
rem For each package: commit pending changes; without an origin remote stop there
rem (repository not created yet); if HEAD has no version tag, run gtr version; if
rem origin does not have the tag yet, run gtr publish. Packages that are already
rem released are skipped, so the script can be run again after fixing a failure.
setlocal EnableExtensions EnableDelayedExpansion

set "MSG=%~1"
if "%MSG%"=="" set "MSG=peer passport ^0.2"
set "BUMP=%~2"
if "%BUMP%"=="" set "BUMP=patch"
set "ROOT=%~dp0"
set "FAILED="
set "DONE="
set "SKIPPED="

cd /d "%ROOT%"
echo === gtr install
if not "%DRY%"=="1" (
    call gtr install
    if errorlevel 1 (
        echo gtr install failed: fix the dependencies first.
        exit /b 1
    )
)

for %%P in (core hash sessions\file sessions\redis sessions\sql strategies\apikey strategies\apple strategies\facebook strategies\github strategies\google strategies\local strategies\magiclink strategies\oauth2) do (
    call :package "%%P"
)

echo.
echo ===========================================
if defined DONE    echo published:  !DONE!
if defined SKIPPED echo skipped:    !SKIPPED!
if defined FAILED (
    echo FAILED:     !FAILED!
    exit /b 1
)
echo all done
exit /b 0

rem ---------------------------------------------------------------------------
:package
set "PKG=%~1"
echo.
echo === %PKG%
if not exist "%ROOT%%PKG%\gtr.json" (
    echo   no gtr.json, skipped
    set "SKIPPED=!SKIPPED! %PKG%"
    exit /b 0
)
pushd "%ROOT%%PKG%"

rem 1. Commit pending changes.
set "DIRTY="
for /f "delims=" %%L in ('git status --porcelain 2^>nul') do set "DIRTY=1"
if defined DIRTY (
    echo   commit: %MSG%
    if not "%DRY%"=="1" (
        git add -A
        git commit -q -m "%MSG%"
        if errorlevel 1 goto :fail
    )
)

rem 2. No remote: the repository is not created yet.
git remote get-url origin >nul 2>&1
if errorlevel 1 (
    echo   no origin remote: committed only (first release later: gtr version 0.1.0^)
    set "SKIPPED=!SKIPPED! %PKG%"
    popd
    exit /b 0
)

rem 3. Version tag on HEAD, or a new version.
set "TAG="
for /f "delims=" %%T in ('git describe --exact-match --tags HEAD 2^>nul') do set "TAG=%%T"
if not defined TAG (
    echo   gtr version %BUMP%
    if "%DRY%"=="1" (
        set "TAG=new"
    ) else (
        call gtr version %BUMP%
        if errorlevel 1 goto :fail
        for /f "delims=" %%T in ('git describe --exact-match --tags HEAD 2^>nul') do set "TAG=%%T"
    )
) else (
    echo   HEAD is already tagged !TAG!
)

rem 4. Publish unless origin already has the tag.
if "%DRY%"=="1" (
    echo   gtr publish
    set "DONE=!DONE! %PKG%"
    popd
    exit /b 0
)
git ls-remote --exit-code --tags origin "refs/tags/!TAG!" >nul 2>&1
if not errorlevel 1 (
    echo   origin already has !TAG!, skipped
    set "SKIPPED=!SKIPPED! %PKG%"
    popd
    exit /b 0
)
call gtr publish
if errorlevel 1 goto :fail
set "DONE=!DONE! %PKG%@!TAG!"
popd
exit /b 0

:fail
echo   FAILED: %PKG%
set "FAILED=!FAILED! %PKG%"
popd
exit /b 0
