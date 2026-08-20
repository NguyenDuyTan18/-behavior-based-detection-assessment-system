# AI Detection Evaluation Report

`Rule Score = Behavior(60) + Artifact(30) + Severity(10)`
`Final Score = Rule Score`
`AI Agent only provides explanation and recommendations.`

## T1547.001 - HKLM - Policy Settings Explorer Run Key
- Technique Name: `Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder`
- Attack Type: `privilege-escalation`
- Detected: `False`
- Rule Score: `69/100`
- AI Confidence: `0/100`
- Final Score: `69/100`
- Score Breakdown: `{'behavior_score': 0.929, 'artifact_score': 0.333, 'severity_score': 0.4, 'total': 69}`

### Evidence Summary
- Expected behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_port_monitors, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
- Observed behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
- Observed MITRE: `N/A`
- Matched alert count: `69`

### Rule Evidence
- `69/100` Time=`2026-07-15T10:13:16.924+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)
- `69/100` Time=`2026-07-15T10:14:23.940+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)
- `69/100` Time=`2026-07-15T10:15:30.209+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-e849f50a-935f-4c6c-b7b0-2140214f4f7a\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)
- `69/100` Time=`2026-07-15T10:16:04.736+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-730f14ae-0b5b-4aba-8362-9261b7659bcb\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)
- `69/100` Time=`2026-07-15T10:17:11.977+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-cb04dbc5-69cb-4f86-9675-2af0a2fd4c52\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)
- `69/100` Time=`2026-07-15T10:18:19.914+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ad92f769-9c18-49e1-ac18-8b494ff5728d\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)
- `69/100` Time=`2026-07-15T10:13:15.881+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)
- `69/100` Time=`2026-07-15T10:14:23.934+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `active_setup, authentication_package, boot_or_logon_autostart_execution, boot_or_logon_autostart_execution_kernel_modules_and_extensions, boot_or_logon_autostart_execution_login_items, boot_or_logon_autostart_execution_lsass_driver, boot_or_logon_autostart_execution_print_processors, boot_or_logon_autostart_execution_re_opened_applications, boot_or_logon_autostart_execution_security_support_provider, boot_or_logon_autostart_execution_shortcut_modification, boot_or_logon_autostart_execution_winlogon_helper_dll, registry_run_key_persistence, time_providers`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (92%), Artifact match (33%), Severity impact (40%)

### AI Analysis
Chế độ rule-based; AI chưa được bật.

---

## T1685.005 - Clear Logs
- Technique Name: `Disable or Modify Tools: Clear Windows Event Logs`
- Attack Type: `defense-impairment`
- Detected: `True`
- Rule Score: `84/100`
- AI Confidence: `0/100`
- Final Score: `84/100`
- Score Breakdown: `{'behavior_score': 1.0, 'artifact_score': 0.667, 'severity_score': 0.4, 'total': 84}`

### Evidence Summary
- Expected behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
- Observed behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
- Observed MITRE: `N/A`
- Matched alert count: `69`

### Rule Evidence
- `84/100` Time=`2026-07-15T10:13:16.924+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)
- `84/100` Time=`2026-07-15T10:14:23.940+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)
- `84/100` Time=`2026-07-15T10:15:30.209+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-e849f50a-935f-4c6c-b7b0-2140214f4f7a\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)
- `84/100` Time=`2026-07-15T10:16:04.736+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-730f14ae-0b5b-4aba-8362-9261b7659bcb\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)
- `84/100` Time=`2026-07-15T10:17:11.977+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-cb04dbc5-69cb-4f86-9675-2af0a2fd4c52\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)
- `84/100` Time=`2026-07-15T10:18:19.914+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ad92f769-9c18-49e1-ac18-8b494ff5728d\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)
- `84/100` Time=`2026-07-15T10:13:15.881+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)
- `84/100` Time=`2026-07-15T10:14:23.934+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `disable_or_modify_tools, disable_or_modify_tools_clear_linux_or_mac_system_logs, disable_or_modify_tools_clear_windows_event_logs, disable_or_modify_tools_disable_or_modify_cloud_log, disable_or_modify_tools_disable_or_modify_linux_audit_system_log, disable_or_modify_tools_disable_or_modify_windows_event_log`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (66%), Severity impact (40%)

### AI Analysis
Chế độ rule-based; AI chưa được bật.

---

## T1078.003 - Create local account with admin privileges
- Technique Name: `Valid Accounts: Local Accounts`
- Attack Type: `initial-access`
- Detected: `True`
- Rule Score: `74/100`
- AI Confidence: `0/100`
- Final Score: `74/100`
- Score Breakdown: `{'behavior_score': 1.0, 'artifact_score': 0.333, 'severity_score': 0.4, 'total': 74}`

### Evidence Summary
- Expected behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
- Observed behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
- Observed MITRE: `N/A`
- Matched alert count: `61`

### Rule Evidence
- `74/100` Time=`2026-07-15T10:13:44.289+0000` Rule=`92021` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - Keywords: `new-object`
  - CommandLine: `\"powershell\" -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -Command \"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;$ErrorActionPreference = 'Stop'; if (\\\"NTLM\\\".ToLower() -NotIn @(\\\"ntlm\\\",\\\"kerberos\\\")) {   Write-Host \\\"Only 'NTLM' and 'Kerberos' auth methods are supported\\\"   exit 1 }  [System.Reflection.Assembly]::LoadWithPartialName(\\\"System.DirectoryServices.Protocols\\\") | Out-Null $di = new-object System.DirectoryServices.Protocols.LdapDirectoryIdentifier(\\\"$env:UserDnsDomain\\\",389)  $passwordList = Get-Content -Path \\\"passwords.txt\\\" foreach ($password in $passwordList){   $credz = new-object System.Net.NetworkCredential(\\\"$ENV:USERNAME\\\", $password, \\\"$env:UserDnsDomain\\\")   $conn = new-object System.DirectoryServices.Protocols.LdapConnection($di, $credz, [System.DirectoryServices.Protocols.AuthType]::NTLM)   try {     Write-Host \\\" [-] Attempting ${password} on account $ENV:USERNAME.\\\"     $conn.bind()     # if credentials aren't correct, it will break just above and goes into catch block, so if we're here we can display success     Write-Host \\\" [!] $ENV:USERNAME:${password} are valid credentials!\\\"   } catch {     Write-Host $_.Exception.Message   } } Write-Host \\\"End of bruteforce\\\"  ; exit $LASTEXITCODE\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:13:16.924+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:14:23.940+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:15:30.209+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-e849f50a-935f-4c6c-b7b0-2140214f4f7a\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:16:04.736+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-730f14ae-0b5b-4aba-8362-9261b7659bcb\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:17:11.977+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-cb04dbc5-69cb-4f86-9675-2af0a2fd4c52\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:18:19.914+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ad92f769-9c18-49e1-ac18-8b494ff5728d\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:13:15.881+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `valid_accounts_cloud_accounts, valid_accounts_default_accounts, valid_accounts_local_accounts`
  - Processes: `powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)

### AI Analysis
Chế độ rule-based; AI chưa được bật.

---

## T1110.001 - Brute Force Credentials of single Active Directory domain user via LDAP against domain controller (NTLM or Kerberos)
- Technique Name: `Brute Force: Password Guessing`
- Attack Type: `credential-access`
- Detected: `True`
- Rule Score: `74/100`
- AI Confidence: `0/100`
- Final Score: `74/100`
- Score Breakdown: `{'behavior_score': 1.0, 'artifact_score': 0.333, 'severity_score': 0.4, 'total': 74}`

### Evidence Summary
- Expected behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
- Observed behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
- Observed MITRE: `N/A`
- Matched alert count: `69`

### Rule Evidence
- `74/100` Time=`2026-07-15T10:13:16.924+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:14:23.940+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:15:30.209+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-e849f50a-935f-4c6c-b7b0-2140214f4f7a\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:16:04.736+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-730f14ae-0b5b-4aba-8362-9261b7659bcb\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:17:11.977+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-cb04dbc5-69cb-4f86-9675-2af0a2fd4c52\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:18:19.914+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ad92f769-9c18-49e1-ac18-8b494ff5728d\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:13:15.881+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:14:23.934+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `brute_force_credential_stuffing, brute_force_password_cracking, brute_force_password_guessing, brute_force_password_spraying`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)

### AI Analysis
Chế độ rule-based; AI chưa được bật.

---

## T1053.005 - Powershell Cmdlet Scheduled Task
- Technique Name: `Scheduled Task/Job: Scheduled Task`
- Attack Type: `execution`
- Detected: `False`
- Rule Score: `62/100`
- AI Confidence: `0/100`
- Final Score: `62/100`
- Score Breakdown: `{'behavior_score': 0.8, 'artifact_score': 0.333, 'severity_score': 0.4, 'total': 62}`

### Evidence Summary
- Expected behaviors: `kubernetes_cronjob, scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
- Observed behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
- Observed MITRE: `N/A`
- Matched alert count: `69`

### Rule Evidence
- `62/100` Time=`2026-07-15T10:13:16.924+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)
- `62/100` Time=`2026-07-15T10:14:23.940+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)
- `62/100` Time=`2026-07-15T10:15:30.209+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-e849f50a-935f-4c6c-b7b0-2140214f4f7a\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)
- `62/100` Time=`2026-07-15T10:16:04.736+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-730f14ae-0b5b-4aba-8362-9261b7659bcb\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)
- `62/100` Time=`2026-07-15T10:17:11.977+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-cb04dbc5-69cb-4f86-9675-2af0a2fd4c52\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)
- `62/100` Time=`2026-07-15T10:18:19.914+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ad92f769-9c18-49e1-ac18-8b494ff5728d\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)
- `62/100` Time=`2026-07-15T10:13:15.881+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)
- `62/100` Time=`2026-07-15T10:14:23.934+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `scheduled_task_job_at, scheduled_task_job_cron, scheduled_task_job_systemd_timers, scheduled_task_persistence`
  - Processes: `cmd.exe, powershell.exe, sh`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (80%), Artifact match (33%), Severity impact (40%)

### AI Analysis
Chế độ rule-based; AI chưa được bật.

---

## T1059.001 - PowerShell Command Execution
- Technique Name: `Command and Scripting Interpreter: PowerShell`
- Attack Type: `execution`
- Detected: `True`
- Rule Score: `74/100`
- AI Confidence: `0/100`
- Final Score: `74/100`
- Score Breakdown: `{'behavior_score': 1.0, 'artifact_score': 0.333, 'severity_score': 0.4, 'total': 74}`

### Evidence Summary
- Expected behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
- Observed behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
- Observed MITRE: `T1059.001, T1059.003`
- Matched alert count: `69`

### Rule Evidence
- `74/100` Time=`2026-07-15T10:13:16.924+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.001`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:14:23.940+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.001`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:15:30.209+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.001`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-e849f50a-935f-4c6c-b7b0-2140214f4f7a\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:16:04.736+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.001`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-730f14ae-0b5b-4aba-8362-9261b7659bcb\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:17:11.977+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.001`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-cb04dbc5-69cb-4f86-9675-2af0a2fd4c52\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:18:19.914+0000` Rule=`92029` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.001`
  - CommandLine: `powershell.exe  -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ad92f769-9c18-49e1-ac18-8b494ff5728d\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:13:15.881+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.003`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-ae0022c7-3772-4318-8040-22e25dacc794\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)
- `74/100` Time=`2026-07-15T10:14:23.934+0000` Rule=`92052` EventID=`1` Match=`summary_match`
  - Behaviors: `command_and_scripting_interpreter, command_and_scripting_interpreter_autohotkey_autoit, command_and_scripting_interpreter_bash, command_and_scripting_interpreter_javascript, command_and_scripting_interpreter_python, command_and_scripting_interpreter_visual_basic, powershell_execution, windows_command_shell_execution`
  - Processes: `cmd.exe, powershell.exe, sh`
  - MITRE: `T1059.003`
  - CommandLine: `\"cmd.exe\" /d /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File \"C:\\Users\\student\\.openaev\\OAEVAgent-Session-Administrator-desktop-kekalfrstudent\\runtimes\\execution-dc3f68f0-512e-4336-ad44-b9663b177423\\execution.ps1\"`
  - Reason: Behavior match (100%), Artifact match (33%), Severity impact (40%)

### AI Analysis
Chế độ rule-based; AI chưa được bật.

---

# Final Average Score: 72/100