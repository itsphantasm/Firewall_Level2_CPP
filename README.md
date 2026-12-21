# Firewall — C++ Level 2 (Windows + Kali)

## Project overview
Firewall is a beginner/intermediate C++ console application that manages Windows Defender Firewall rules, reads Windows Firewall DROP logs, identifies repeated blocked attempts, records events, and can automatically block private IPv4 sources that exceed a configurable threshold.

**Important:** Windows Defender Firewall performs the actual packet filtering. This project is a C++ monitoring, detection, logging, and rule-management layer; it is not a custom kernel firewall or deep packet inspection engine.

## Requirements
- Windows 10/11
- MinGW-w64 g++ (C++17) or another compiler that supports C++17
- Windows PowerShell with the `NetSecurity` module (included on supported Windows editions)
- Administrator privileges
- Kali Linux in VirtualBox for authorised lab testing
- A VirtualBox Host-only Network shared by the Windows and Kali VMs

## Files
- `main.cpp`: menu and program entry point
- `firewall.cpp/.h`: Windows Firewall rule management and hosts-file website filtering
- `monitoring.cpp/.h`: reads Windows Firewall log records
- `detection.cpp/.h`: identifies repeated DROP records
- `logging.cpp/.h`: writes application security events
- `automatic_blocking.cpp/.h`: continuous detection and private-IP auto-blocking
- `logs/security_log.txt`: application event log (created at runtime)

## Compile
Open Command Prompt in this folder and run:

```bat
g++ -std=c++17 main.cpp firewall.cpp monitoring.cpp detection.cpp logging.cpp automatic_blocking.cpp -o Firewall.exe
```

## Run
Open **Command Prompt as Administrator**, change to this folder, then run:

```bat
Firewall.exe
```

VS Code is an editor; it does not itself provide the C++ compiler. Install MinGW-w64 or use an installed Visual Studio C++ toolchain.

## First-time setup
1. Run `Firewall.exe` as Administrator.
2. Select menu option `7` to enable Windows Firewall blocked-packet logging.
3. Check that the log path is `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`.
4. Use option `8` after generating traffic to inspect recent DROP records.
5. Use option `9` to perform a one-time detection scan.
6. Use option `10` for continuous monitoring and automatic blocking. Press Ctrl+C to stop.

Windows Firewall logging records traffic that the firewall blocks. It does not automatically record every successful connection in this configuration.

## Safe lab setup
Use a **VirtualBox Host-only Network**, not Bridged networking or a public network. Keep both VMs on the same host-only network. Do not test against networks or devices you do not own or have explicit permission to assess.

On Windows, run `ipconfig` and identify the Host-only adapter IPv4 address.
On Kali, run:

```bash
ip -br addr
```

Use the private Host-only IPv4 address of Kali as the test source. Do not use a public IP address for automatic-block testing.

## Demonstration outline
1. Confirm Windows Firewall is enabled (option 1).
2. Enable blocked-packet logging (option 7).
3. Create a temporary test service on Windows if available, or choose a closed/unallowed TCP port.
4. From Kali, make repeated connection attempts to the Windows Host-only IP and a test port. For example:

```bash
for i in {1..12}; do nc -zvw1 WINDOWS_HOST_ONLY_IP 45678; done
```

The test port must be unused/unallowed and the firewall must be configured to log blocked traffic. Replace `WINDOWS_HOST_ONLY_IP` with the actual lab IP. This is a controlled connection test, not an attack against a third party.

5. Return to the Windows application and select option 8 to inspect DROP entries.
6. Select option 9 to scan once.
7. Select option 10 to start continuous monitoring. Generate another set of attempts from Kali.
8. Verify the automatic block rule using option 5.
9. Remove the test rule using option 6 after the demonstration.

**Note:** A DROP record may not appear if another firewall rule, service configuration, network profile, VM network mode, or Windows filtering component changes the traffic path. Verify the Windows log before claiming detection succeeded.

## Detection policy
- Default threshold: 8 DROP records from one source IP within 60 seconds.
- Automatic blocking is restricted to RFC1918 private IPv4 ranges (10/8, 172.16/12, 192.168/16).
- The automatic-block loop runs every 5 seconds.
- The threshold is a demonstration heuristic, not proof that a source is malicious. Legitimate misconfiguration can also generate repeated blocked traffic.

## Website filtering (new)
- Menu option 12 blocks a domain or URL by adding `0.0.0.0` entries to the Windows hosts file.
- Menu option 13 allows it again by removing only the hosts-file entries tagged `# FirewallStudentProject`.
- Menu option 14 lists domains blocked by this project.
- Enter a hostname or URL, for example `example.com` or `https://example.com/some/page`. The program blocks the hostname, not just the page path, and adds both the apex domain and its `www` hostname.
- Website filtering requires Administrator privileges and affects name resolution on this Windows computer. Restart the browser or clear its DNS cache if a previously opened site remains accessible.
- This is domain-level filtering, not URL-path filtering, application filtering, or encrypted-traffic inspection. It does not guarantee that every app/browser will obey the hosts file.

## Important limitations
- The application analyses Windows Firewall text logs; it is not a packet sniffer.
- It detects repeated **blocked** attempts visible in the log, not all connection attempts.
- The sample detector uses a simple time-window count and is intended for a controlled student lab.
- The application does not perform deep packet inspection, IDS signature matching, malware analysis, or distributed attack detection.
- Windows Defender Firewall block rules can override conflicting allow rules. The current manual IP rules apply to inbound traffic only.\n- Website allow removes this project's tagged hosts-file block entries; it does not override blocks added by other software, DNS filtering, or browser policies.
- Rule changes affect the Windows machine on which the application runs.

## Cleanup
Use option 5 to list project rules and option 6 to remove the rules created during testing. You can also use Windows PowerShell as Administrator:

```powershell
Get-NetFirewallRule -Group "FirewallStudentProject"
```

To remove only this project's rules after the lab:

```powershell
Remove-NetFirewallRule -Group "FirewallStudentProject"
```

Do not run the cleanup command if you need to retain the project's rules.
