# Reproducing R2 command-execution confirmation on the local lab

This walks through proving, end to end, that Vulnora detects and **confirms** a
PHP command-execution vulnerability (Requirement R2 / php2shell at the web
level; CWE-78) on the intentionally-vulnerable lab in [`lab/`](../lab), and
records the returned output of a benign command as evidence in the report.

Authorized, loopback-only, non-destructive. Confirmation uses fixed harmless
`echo` markers; it never runs attacker-chosen or destructive commands.

## 1. Start the lab

Docker:

```
docker compose -f lab/compose.yaml up --build
```

or, with the PHP CLI (PowerShell on Windows):

```powershell
php -S 127.0.0.1:8080 -t .\lab
```

The lab is now at `http://127.0.0.1:8080/` (loopback only).

## 2. Build / install Vulnora

```powershell
go build -o vulnora.exe .\cmd\vulnora
```

## 3. Run the active scan

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -active -authorize-lab -scope path -max-requests 50 -output r2.json
```

- `-active -authorize-lab` are required: the command-execution check is gated and
  never runs against anything but an explicitly authorized loopback target.
- The scanner crawls the lab root, discovers `/command-vulnerable.php`, and runs
  the bounded three-request proof (baseline, independent control, probe).

## 4. Expected result

The finding is reported as **confirmed**:

```
[medium] Bounded command interpretation in owned loopback PHP fixture (confirmed)
         at http://127.0.0.1:8080/command-vulnerable.php?input=[REDACTED]
```

In `r2-summary.md` / `r2-summary.html`, finding F-01:

- **Classification:** confirmed
- **CWE:** CWE-78 (OS Command Injection) · **OWASP:** A05:2025 Injection
- **Evidence:** "Injected benign command separator (`&& echo <marker>`) executed
  in the lab shell; the fixture returned the marker on its own output line, which
  reflection cannot produce. Captured benign command output recorded in the
  parameter assessment..."
- The parameter assessment records the literal captured output lines
  (`"VULNORA_CMD_BASE"` then `"VULNORA_CMD_EXEC_2026"`), demonstrating the shell
  executed the injected command rather than reflecting the input.

The secure control (`command-secure.php`) is **not** confirmed, which shows the
check does not false-positive on escaped input.

## 5. Optional: human-visible proof for the report

To capture a screenshot of a real benign command's output (e.g. the OS identity)
flowing through the same sink, request it directly against the lab:

```powershell
# Windows
curl.exe "http://127.0.0.1:8080/command-vulnerable.php?input=x%20%26%26%20whoami"
# Linux/macOS lab host
curl "http://127.0.0.1:8080/command-vulnerable.php" --data-urlencode "input=x && id" -G
```

The response contains the output of the injected `whoami` / `id`, confirming the
vulnerable endpoint runs arbitrary shell commands. This manual step is for an
illustrative screenshot only; Vulnora's automated confirmation deliberately
stays with fixed harmless markers.
