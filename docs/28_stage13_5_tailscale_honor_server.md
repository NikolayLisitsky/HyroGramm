# HyroGramm 13.5 — HONOR as server, second Windows PC as client (Tailscale)

**Based on Stage13 DH Auto/NoManual 0.7.1. This patch upgrades server to 0.7.2.**

## Topology

- HONOR: HyroGrammServer + PostgreSQL 18 + RabbitMQ + optional local HyroGrammClient.
- Second PC: Tailscale + HyroGrammClient (separate account); does NOT need PostgreSQL or RabbitMQ.
- Friend later: third Tailscale node running another client.
- REST HTTP/TCP port 8080 over the Tailscale tunnel. RabbitMQ TCP/5672 and PostgreSQL TCP/5432 remain bound to 127.0.0.1, not exposed to tailnet.
- No port forwarding and no public IPv4 necessary.

## 0. Security and limitations

This is a **coursework prototype**, not a hardened public messenger. Qt HTTP Server should not be exposed to the open internet. Do not set HYRO_API_BIND_IP to `0.0.0.0` or a public/LAN IP. The code accepts only a numeric Tailscale IPv4 in 100.64.0.0/10, actually configured on the HONOR host; localhost always stays available.

The app talks HTTP (unencrypted at the application transport layer), relying on WireGuard/Tailscale to protect host-to-host traffic. Tailscale admin policies and Windows Firewall should permit only trusted computers. DH is unauthenticated: **a fingerprint displayed in the app is not proof of peer identity** unless verified independently. Do not treat this as production end-to-end identity authentication. Windows system CSPRNG is still used.

## 1. Both computers: Tailscale

1. Install from https://tailscale.com/download/windows and sign in. Both PCs should be in the same tailnet. For the friend's personal account later, invite their account/device; do not share login credentials.
2. On HONOR, run in PowerShell:

```powershell
$ts = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
& $ts status
$honorIp = (& $ts ip --4).Trim()
$honorIp
```

3. On second PC, check `& "$env:ProgramFiles\Tailscale\tailscale.exe" status` and `tailscale ping <HONOR-IP>`. The IP typically starts with 100, but must be in 100.64.0.0/10. Make sure Tailscale `Allow incoming connections` is enabled on HONOR.

## 2. HONOR: Windows Firewall, restricted to second PC

Find the second PC's Tailscale IP using `tailscale ip --4` on **that PC**. Run the next commands on HONOR **in PowerShell as Administrator**, replacing only the two values:

```powershell
$honorIp = '100.XX.YY.ZZ'       # actual HONOR Tailscale IPv4
$clientIp = '100.AA.BB.CC'      # actual second-PC Tailscale IPv4
New-NetFirewallRule -DisplayName 'HyroGramm API (Tailscale test)' `
  -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol TCP `
  -LocalAddress $honorIp -RemoteAddress $clientIp -LocalPort 8080
```

This grants TCP/8080 to the **specified remote IP only**, on the HONOR Tailscale IP. Never create broad firewall exceptions for PostgreSQL 5432 or RabbitMQ 5672. If an old overly broad HyroGramm firewall allow-rule exists, inspect/remove it first. For a third client later, add a second restricted rule.

## 3. HONOR: build, tests and server

Close any running HyroGrammServer/HyroGrammClient. Install this patch in `C:\HyroGramm`.

```powershell
cd C:\HyroGramm
$env:Path = 'C:\msys64\ucrt64\bin;' + $env:Path
cmake -S . -B build -G 'MinGW Makefiles' -DCMAKE_PREFIX_PATH='C:/msys64/ucrt64' -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

**Expected:** 15/15 tests (previous 14 + `HyroNetworkEndpointTest`). Full Qt/Windows build has NOT been run during archive preparation.

Keep your **existing PostgreSQL and RabbitMQ environment configuration** as before (`HYRO_DB_PASSWORD`, `HYRO_AMQP_*`, local hosts). In the **same PowerShell process** that starts the server:

```powershell
$ts = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
$env:HYRO_API_BIND_IP = (& $ts ip --4).Trim()
.\build\HyroGrammServer.exe
```

It should listen on **both** `http://127.0.0.1:8080` and `http://<HONOR-TS-IP>:8080`. If unset, it listens ONLY on localhost (safe default). Check both endpoints from HONOR with `Invoke-RestMethod` and expected version 0.7.2.

## 4. Second PC: install portable client

On HONOR after a successful Windows build:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\package_client13_5.ps1
```

Copy `C:\HyroGramm\dist\HyroGrammClient13_5.zip` to second PC, extract it, and launch `Start-HyroGrammClient.cmd`. Enter HONOR's Tailscale IPv4 (numeric only). It sets `HYRO_SERVER_URL=http://<HONOR-IP>:8080` for the launched process. Default client launched without this variable connects to localhost on HONOR as before.

Use a **different user account** on the second PC. Existing user accounts stay in HONOR PostgreSQL. Client SQLite history is local to each PC and is not automatically synced (the project intentionally stores message history locally).

If windeployqt reports missing DLLs, check missing runtime and Qt SQL plugin `sqldrivers/qsqlite.dll` in the distribution. If running the EXE from a regular PowerShell window on the second PC, set `HYRO_SERVER_URL` in that window before launching.

## 5. Connectivity diagnostics from second PC

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\tailscale13_5_smoke.ps1 -ServerIp '100.XX.YY.ZZ'
```

The smoke script is included in **project sources**. If you transferred only the portable client archive, invoke these commands manually instead:

```powershell
$honorIp = '100.XX.YY.ZZ'
& "$env:ProgramFiles\Tailscale\tailscale.exe" ping $honorIp
Test-NetConnection $honorIp -Port 8080
Invoke-RestMethod "http://$($honorIp):8080/health"
```

Do not try `127.0.0.1` from second PC: that targets the second PC, not HONOR.

## 6. Functional checks

- HONOR local client and second PC client can both log in with different accounts.
- Contact request/accept, secret room, auto DH exchange (shows fingerprint with unauthenticated-peer warning).
- Text both directions, Shift+Enter, local SQLite history, file sending both ways, 50 MiB if practical.
- Cancel/restore and contact remove/re-add behavior unchanged.
- Windows Firewall remote restrictions, no direct broker/DB access from second PC.
- Test with different Wi-Fi or mobile hotspot to verify actual internet/VPN operation (not just LAN).
- Friend across cities to be tested in stage 14 after local two-computer testing.

## Troubleshooting

- `HYRO_API_BIND_IP ... currently assigned`: verify Tailscale is connected and `tailscale ip --4` prints a valid local IP; restart server after Tailscale comes up.
- `tailscale ping` works but TCP 8080 fails: check server binding, Windows Firewall and Tailscale ACL/shields-up; do not disable firewall globally.
- HTTP `/health` works but login fails: ensure both clients use current app build and same HONOR server, with different accounts.
- `HYRO_SERVER_URL` rejected: input must be `http://100.64.0.0/10-IPv4:8080` with no path; do not use `http://192.168...` or `http://public-ip...`.
- Session resets when switching VPN: DH session reestablishes; remote clients must remain in same tailnet. Incomplete pre-restart transfers may not decrypt due to ephemeral keys.
- Tailscale DERP relays can slow 50 MiB transfers substantially.

Sources for setup: https://tailscale.com/docs/install/windows ; https://tailscale.com/docs/how-to/connect-to-devices ; https://doc.qt.io/qt-6/qabstracthttpserver.html
