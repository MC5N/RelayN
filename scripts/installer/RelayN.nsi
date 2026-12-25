Unicode true
RequestExecutionLevel user
ManifestDPIAware true
SetCompressor /SOLID lzma
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\RelayN"
!define RUNKEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define LOGO "..\..\src\icons\relayn.ico"
Name "RelayN"
OutFile "..\..\dist\RelayN-${VERSION}-Setup-x64.exe"
InstallDir "$LOCALAPPDATA\Programs\RelayN"
BrandingText "RelayN  ${VERSION}   |   Windows x64   |   ${DEVELOPER}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "RelayN"
VIAddVersionKey "FileDescription" "RelayN Setup (Windows x64)"
VIAddVersionKey "FileVersion" "${VERSION}.0"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "${DEVELOPER}"
VIAddVersionKey "LegalCopyright" "Copyright © ${DEVELOPER}"

!define MUI_ICON "${LOGO}"
!define MUI_UNICON "${LOGO}"
!define MUI_WELCOMEFINISHPAGE_BITMAP "sidebar.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP_STRETCH FitControl
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "$(WelcomeTitle)"
!define MUI_WELCOMEPAGE_TEXT "$(WelcomeInfo)"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\relay.exe"
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "$(DesktopLink)"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION AddDesktopLink
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

LangString WelcomeTitle 2052 "欢迎安装 RelayN"
LangString WelcomeTitle 1033 "Welcome to RelayN"
LangString WelcomeInfo 2052 "在一个窗口中查看网络连接，管理代理服务器，并按应用、域名或端口分流。$\r$\n$\r$\n安装程序仅为当前用户安装 RelayN，并添加开始菜单快捷方式。已有的代理配置会保留。$\r$\n$\r$\n安装前，请先从系统托盘退出正在运行的 RelayN。"
LangString WelcomeInfo 1033 "Monitor connections, manage proxies and route traffic by application, host or port.$\r$\n$\r$\nSetup installs RelayN for your Windows account and adds a Start menu shortcut. Existing profiles are preserved.$\r$\n$\r$\nExit any running copy of RelayN from the system tray before continuing."
LangString DesktopLink 2052 "创建桌面快捷方式"
LangString DesktopLink 1033 "Create a desktop shortcut"
LangString Busy 2052 "请先停止分流或隧道，从系统托盘退出 RelayN，然后重试。"
LangString Busy 1033 "Stop routing or tunneling and exit RelayN from the system tray before retrying."
LangString BadDir 2052 "请使用空文件夹，或选择原来的 RelayN 安装目录。"
LangString BadDir 1033 "Choose an empty folder or the existing RelayN installation directory."

!macro CheckRunning
  System::Call 'kernel32::OpenMutexW(i 0x100000, i 0, w "Local\RelayN.UI.SingleInstance.v1") p.r0 ?e'
  Pop $1
  ${If} $0 != 0
    System::Call 'kernel32::CloseHandle(p r0)'
  ${ElseIf} $1 == 2
    Goto notRunning
  ${EndIf}
  MessageBox MB_ICONEXCLAMATION|MB_OK "$(Busy)" /SD IDOK
  SetErrorLevel 2
  Quit
  notRunning:
!macroend

Function .onInit
  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_ICONSTOP|MB_OK "RelayN requires Windows x64." /SD IDOK
    SetErrorLevel 1
    Quit
  ${EndIf}
  SetRegView 64
  SetShellVarContext current
  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"
  ${If} $0 != ""
    StrCpy $INSTDIR $0
  ${EndIf}
FunctionEnd

Function AddDesktopLink
  CreateShortCut "$DESKTOP\RelayN.lnk" "$INSTDIR\relay.exe"
  WriteRegDWORD HKCU "${ARP}" "DesktopLink" 1
FunctionEnd

; Generate both the install and uninstall lists from the same explicit manifest.
!macro Item source folder name
  !ifdef REMOVING
    Delete "$INSTDIR\${folder}${name}"
  !else
    SetOutPath "$INSTDIR\${folder}"
    File "/oname=${name}" "${source}"
  !endif
!macroend

!macro Payload
  !insertmacro Item "..\..\target\release\relay.exe" "" "relay.exe"
  !insertmacro Item "..\..\target\release\relay-service.exe" "" "relay-service.exe"
  !insertmacro Item "..\..\target\release\relay-tunnel.exe" "" "relay-tunnel.exe"
  !insertmacro Item "..\..\target\release\wintun.dll" "" "wintun.dll"
  !insertmacro Item "${VCRUNTIME}" "" "vcruntime140.dll"
  !insertmacro Item "..\..\README.md" "" "README.md"
  !insertmacro Item "..\..\target\release\docs\guide.html" "docs\" "guide.html"
  !insertmacro Item "..\..\examples\profile.example.json" "examples\" "profile.example.json"
  !insertmacro Item "..\..\licenses\Wintun-LICENSE.txt" "licenses\" "Wintun-LICENSE.txt"
  !insertmacro Item "..\..\licenses\lucide-ISC.txt" "licenses\" "lucide-ISC.txt"
  !insertmacro Item "..\..\licenses\tun2proxy-MIT.txt" "licenses\" "tun2proxy-MIT.txt"
  !insertmacro Item "..\..\docs\ARCHITECTURE.md" "docs\" "ARCHITECTURE.md"
  !insertmacro Item "..\..\docs\DESIGN.md" "docs\" "DESIGN.md"
  !insertmacro Item "..\..\docs\IPC.md" "docs\" "IPC.md"
  !insertmacro Item "..\..\docs\TESTING-TRAFFIC.md" "docs\" "TESTING-TRAFFIC.md"
  !insertmacro Item "..\..\docs\images\relayn-dark.png" "docs\images\" "relayn-dark.png"
  !insertmacro Item "..\..\docs\images\relayn-light.png" "docs\images\" "relayn-light.png"
  !insertmacro Item "..\..\src\icons\relayn.svg" "src\icons\" "relayn.svg"
!macroend

Section "RelayN"
  !insertmacro CheckRunning
  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"
  ${If} $0 != $INSTDIR
    ${If} $0 != ""
      IfFileExists "$0\Uninstall.exe" invalidDir
    ${EndIf}
    FindFirst $1 $2 "$INSTDIR\*"
    ${While} $2 != ""
      ${If} $2 != "."
      ${AndIf} $2 != ".."
        FindClose $1
        Goto invalidDir
      ${EndIf}
      FindNext $1 $2
    ${EndWhile}
    FindClose $1
  ${EndIf}
  Goto install
  invalidDir:
    MessageBox MB_ICONSTOP|MB_OK "$(BadDir)" /SD IDOK
    SetErrorLevel 3
    Quit
  install:
  SetOverwrite on
  !insertmacro Payload
  SetOutPath "$INSTDIR"
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortCut "$SMPROGRAMS\RelayN.lnk" "$INSTDIR\relay.exe"
  WriteRegStr HKCU "${ARP}" "DisplayName" "RelayN"
  WriteRegStr HKCU "${ARP}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${ARP}" "Publisher" "${DEVELOPER}"
  WriteRegStr HKCU "${ARP}" "DisplayIcon" "$INSTDIR\relay.exe,0"
  WriteRegStr HKCU "${ARP}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${ARP}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${ARP}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${ARP}" "NoModify" 1
  WriteRegDWORD HKCU "${ARP}" "NoRepair" 1
  ${If} ${Errors}
    SetErrorLevel 4
    Abort
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext current
  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"
  ${If} $0 != $INSTDIR
    SetErrorLevel 3
    Quit
  ${EndIf}
  !insertmacro CheckRunning
  ReadRegStr $0 HKCU "${RUNKEY}" "RelayN"
  ${If} $0 == '"$INSTDIR\relay.exe"'
    DeleteRegValue HKCU "${RUNKEY}" "RelayN"
  ${EndIf}
  ReadRegDWORD $0 HKCU "${ARP}" "DesktopLink"
  ${If} $0 == 1
    Delete "$DESKTOP\RelayN.lnk"
  ${EndIf}
  Delete "$SMPROGRAMS\RelayN.lnk"
  !define REMOVING
  !insertmacro Payload
  Delete "$INSTDIR\Uninstall.exe"
  DeleteRegKey HKCU "${ARP}"
  RMDir "$INSTDIR\src\icons"
  RMDir "$INSTDIR\src"
  RMDir "$INSTDIR\docs\images"
  RMDir "$INSTDIR\docs"
  RMDir "$INSTDIR\examples"
  RMDir "$INSTDIR\licenses"
  RMDir "$INSTDIR"
SectionEnd
