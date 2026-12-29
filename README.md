# CipherTrap

Ransomware detection, encrypted backup, and recovery for a folder of files.

## Features

- Encrypted snapshots of a folder (AES-256-GCM, key derived with Argon2id)
- Scheduled automatic backups with snapshot rotation
- Honeyfile decoys that alert when touched
- File monitoring with a risk score and a web dashboard
- Restore to a separate folder; originals are never overwritten

## Setup

```bash
pip install -r requirements.txt
```

Store the vault password in your operating-system credential manager:

```bash
python manage_vault_key.py check
python manage_vault_key.py set
python manage_vault_key.py recovery-setup
```

Supported native stores: Windows Credential Locker, Apple Keychain, and Linux
Secret Service (GNOME Keyring/KWallet). CipherTrap refuses plaintext/fail
keyring backends. In headless automation, an environment variable can still
be supplied for that process, but do not hard-code it in scripts or commit it.

## Usage

Back up a folder (defaults to `my_important_files/`):

```bash
python backup_my_files.py
python backup_my_files.py path/to/folder
```

Restore a snapshot (defaults to `my_important_files_restored/`):

```bash
python recovery_my_files.py SNAPSHOT_ID
python recovery_my_files.py SNAPSHOT_ID --to some_other_folder
```

Run the dashboard on a folder:

```bash
python dashboard/app.py path/to/folder
```

Open http://127.0.0.1:5000.

Run the attack simulator. It only works on a demo folder, which must contain a
`.ciphertrap_demo` marker file or not exist yet:

```bash
python tests/simulate_attack.py demo_folder
```

Run the tests:

```bash
python -m pytest tests/ -v
```

## Configuration

All optional, set as environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `CIPHERTRAP_VAULT_PASSWORD` | prompt | Password for encrypting and decrypting snapshots |
| `CIPHERTRAP_VAULT_DIR` | `vault/` | Where encrypted snapshots are stored |
| `CIPHERTRAP_LOG_DIR` | `logs/` | Where the audit log is written |
| `CIPHERTRAP_BACKUP_INTERVAL` | `300` | Seconds between automatic backups |
| `CIPHERTRAP_MAX_SNAPSHOTS` | `10` | Snapshots kept before the oldest are deleted |

## Layout

```
core/              detection, encryption, snapshots, recovery, scheduling
dashboard/         Flask dashboard
tests/             unit tests and attack simulator
docs/              viva guide
backup_my_files.py       create a snapshot
recovery_my_files.py     restore a snapshot
```

## Security notes

- Keep the vault on a separate disk or copy it off the machine. A backup on the same disk fails with the disk.
- Losing the vault password means losing access to every snapshot.
- Detection is heuristic. Keep normal backups as well.


## Dashboard pages
Dedicated sidebar routes: `/`, `/threat-detection`, `/honeyfiles`, `/backup-vault`, and `/audit-trail`. Existing monitoring and JSON API endpoints are retained.


## Safer vault password storage

Install dependencies, then save the existing vault password in your operating-system keyring:

```bash
python -m pip install -r requirements.txt
python manage_vault_key.py set
python manage_vault_key.py recovery-setup
```

CipherTrap prefers the OS keyring, then accepts `CIPHERTRAP_VAULT_PASSWORD` for automation/legacy use, then prompts in a terminal. On Linux, the desktop Secret Service/keyring must be available and unlocked. The password is not written to a normal project configuration file.

### Recovery credential and restore authentication

After saving the password in the keyring, run:

```bash
python manage_vault_key.py recovery-setup
```

CipherTrap creates `vault/recovery-credential.json`, an encrypted envelope containing the vault password. The envelope is protected with a randomly generated recovery code using Argon2id and AES-256-GCM. The recovery code is displayed once; store it offline in a password manager or other secure location. The code is not stored in plaintext by CipherTrap. If the keyring is lost, run `python manage_vault_key.py recover` and enter the recovery code; the password is decrypted in memory and saved back to the OS keyring. The recovery envelope alone is not sufficient to reveal the password.

Every command-line restore now asks for the vault password again using hidden terminal input, even if a keyring entry exists. This is a simple re-authentication step for the restore operation. The dashboard status and audit APIs do not return vault passwords or recovery codes; the current dashboard has no browser-based restore endpoint.

To remove only the keyring entry, run `python manage_vault_key.py delete`. Existing snapshots and the recovery envelope are unchanged. **Keep the recovery code safe:** anyone who obtains both the envelope and recovery code can recover the vault password. If both the keyring credential and recovery code are lost, the snapshots cannot be decrypted. This feature does not change existing snapshot files or their AES-256-GCM/Argon2id format.

The dashboard includes `/all` for a consolidated view. Individual workspaces remain available at `/`, `/threat-detection`, `/honeyfiles`, `/backup-vault`, and `/audit-trail`.


## Cross-platform keyring support

CipherTrap uses the Python `keyring` package with an explicitly validated
native backend: Windows Credential Locker on Windows, Apple Keychain on macOS,
and Secret Service on Linux. Run `python manage_vault_key.py check` to verify
the active backend before saving credentials. If no supported native backend
is available or unlocked, configure the OS credential store; do not switch to
a plaintext keyring backend.

PowerShell:
```powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
py -m pip install -r requirements.txt
py manage_vault_key.py check
py manage_vault_key.py set
py manage_vault_key.py recovery-setup
```

Linux/macOS:
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python manage_vault_key.py check
python manage_vault_key.py set
python manage_vault_key.py recovery-setup
```

To restore the OS keyring credential from the separately stored recovery code:
```bash
python manage_vault_key.py recover
```
The recovery envelope is stored under the configured vault directory. Keep
the recovery code separate from the envelope. A stolen envelope plus its code
reveals the vault password. Every CLI restore requires fresh hidden password
entry. Native keyring availability must be tested on the target OS; headless
Linux may require an unlocked Secret Service session.

## Security hardening included in this upgrade

- New snapshots authenticate `manifest.json` with an HMAC-SHA-256 key derived from the vault password using Argon2id. The HMAC sidecar is `manifest.hmac.json`; changing the manifest or using the wrong password causes restore to be refused. Older snapshots that contain only `manifest.sha256` remain readable for compatibility, but that legacy checksum detects accidental corruption only and is not authentication against a malicious editor.
- Restore validates snapshot identifiers and manifest paths, rejects POSIX/Windows traversal, checks encrypted-file containment, and refuses destination symlink escapes.
- Honeyfile deployment uses exclusive file creation and never overwrites an existing user file.
- Snapshot creation skips symlinks and avoids including a vault located inside the protected source tree. File hashes are calculated from the exact bytes that are encrypted.
- Ransomware scoring uses recent activity windows. The CLI and dashboard clear raw counters after each scoring pass and expire timestamped extension observations.

These controls improve safety but do not make the application a substitute for offline, versioned backups or endpoint protection. Test recovery on a separate copy of important data before relying on it.


## Optional offline / external backup vault

CipherTrap can keep a second copy of each completed encrypted snapshot on a
removable drive or a mounted network/offline disk. Set
`CIPHERTRAP_EXTERNAL_VAULT_DIR` to the destination **before** starting a backup
or the dashboard.

PowerShell:
```powershell
$env:CIPHERTRAP_EXTERNAL_VAULT_DIR = "E:\CipherTrap_Offline_Vault"
python backup_my_files.py --once
```

Linux/macOS:
```bash
export CIPHERTRAP_EXTERNAL_VAULT_DIR="/media/$USER/CipherTrap_Offline_Vault"
python backup_my_files.py --once
```

The external copy is staged, file-hash verified, and renamed into place only
after verification. Local retention cleanup does not prune the external vault,
so it acts as a second, append-only copy. Disconnect the removable drive after
backup completes and keep it physically separate. The external vault is still
encrypted with the same vault password; keep the recovery code separately.
If the drive is unavailable or replication fails, the backup command reports
an error; check that the destination is mounted and writable.

## Audit log PDF export

Open the dashboard's **Audit Trail** page and select **Download PDF summary**.
The PDF contains all currently recorded audit entries, event details, entry
hashes, previous hashes, and the hash-chain verification result. Install
dependencies with `python -m pip install -r requirements.txt` to enable export.

## Cross-platform CI checks

GitHub Actions runs the automated test suite on Ubuntu, Windows, and macOS
for pushes and pull requests. These are CI-hosted operating-system checks;
they do not replace testing with each target machine's actual hardware and
desktop keyring session.

## Detection and backup safety

- Activity is scored over a rolling 60-second window. Ten or more changed files, or ten or more extension changes, raise the score.
- Two or more changed decoys together with encrypted-looking content score at least 80, even if only a few files changed.
- A high-risk result stays on the dashboard for 10 minutes.
- Backups run every 5 minutes. Up to 10 snapshots are kept: the 4 newest, one for each of the 3 previous hours and 3 previous days.
- If an attack is detected, backups continue but auto-delete switches off until you run `python backup_my_files.py --once --resume-cleanup`. This is refused while files still look encrypted (add `--force` if the changes are yours). Disk use grows meanwhile.
