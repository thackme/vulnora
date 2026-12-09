# Vulnora R2 command-execution lab (intentionally vulnerable)

**This lab is deliberately insecure. It exists only so Vulnora can demonstrate,
on a disposable loopback target, that it detects and CONFIRMS command execution
(Requirement R2 / php2shell, web level; CWE-78). Do not deploy, expose, or run it
on any shared or production host. Authorized local use only.**

## What is in here

| File | Purpose |
|------|---------|
| `command-vulnerable.php` | Vulnerable sink: concatenates request input straight into a shell command, so a `&&` separator runs a second command. |
| `command-secure.php` | Safe control: same shape but `escapeshellarg()` neutralises metacharacters. Vulnora should report this as NOT confirmed. |
| `index.php` | Lab landing page linking the endpoints so the scanner's crawl discovers them. |
| `Dockerfile`, `compose.yaml` | Run the lab in a container, published to `127.0.0.1` only. |

## Running the lab

**Docker (recommended):**

```
docker compose up --build
```

The app is served at `http://127.0.0.1:8080/` and is reachable only from the
local machine.

**Without Docker (PHP CLI built-in server):**

```
php -S 127.0.0.1:8080 -t ./lab
```

## Proving Vulnora finds R2 on it

See [`../docs/R2_COMMAND_EXECUTION_LAB.md`](../docs/R2_COMMAND_EXECUTION_LAB.md)
for the exact, reproducible command sequence and expected output.

## Why this is safe to run

- Binds to loopback (`127.0.0.1`) only.
- Vulnora's confirmation uses fixed, harmless markers (`echo` of a known string)
  and never executes attacker-chosen or destructive commands.
- The scanner only reaches this check with `-active -authorize-lab` against an
  exact loopback target, and records the returned benign command output as
  evidence — it establishes command *execution*, not host compromise.
