# FastFIDO

Fast, direct YubiKey authentication on Windows without the Windows Security chooser.

- SSH agent with agent forwarding.
- Chrome passkey authentication, including WebAuthn PRF and Bitwarden vault unlock.
- A single PIN and touch dialog for both SSH and browser authentication.

<img width="155" height="200" alt="image" src="https://github.com/user-attachments/assets/7d822142-a729-44a0-ab56-da8d14f66ef3" />
<img width="357" height="200" alt="image" src="https://github.com/user-attachments/assets/0df7f038-4c1e-4ddb-a6bb-b8130432dd70" />
<img width="213" height="200" alt="image" src="https://github.com/user-attachments/assets/6f7af3f0-353f-4bd7-8e40-4404f8c34f60" />

## Installation

For Chrome support, build the native messaging host on Linux with x86-64 MinGW:

```sh
make
```

Install the repository and, for Chrome, `fastfido-native.exe` in an administrator-owned `C:\Program Files\FastFIDO` directory. Install Python 3.13 system-wide and run in elevated PowerShell:

```powershell
cd "$env:ProgramFiles\FastFIDO"
& "$env:ProgramFiles\Python313\python.exe" -m venv .venv
& .\.venv\Scripts\python.exe -I -m pip install -r requirements.txt
.\install-startup.ps1 -SshKey "$HOME\.ssh\id_ed25519_sk"
```

Use the path to your existing hardware-backed SSH key. Omit `-SshKey` for browser-only use.

## SSH

Get your agent path in PowerShell:

```powershell
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
"//./pipe/FastFIDO.agent.$sid"
```

Add the resulting path to your SSH config:

```ssh-config
Host your-host
    IdentityAgent //./pipe/FastFIDO.agent.YOUR-SID
    IdentityFile ~/.ssh/id_ed25519_sk.pub
    IdentitiesOnly yes
    ForwardAgent yes
```

Enable agent forwarding only for trusted hosts.

## Chrome

1. Open `chrome://extensions`, enable Developer mode, and load the `chrome` directory as an unpacked extension.
2. Copy its extension ID and run in elevated PowerShell:

```powershell
.\register-chrome.ps1 -ExtensionId "YOUR-EXTENSION-ID"
```

FastFIDO stays enabled until toggled off using its toolbar icon.

## Tested

- Windows 11, YubiKey 5C NFC.
- Chrome WebAuthn authentication and matching PRF results.
- Bitwarden web vault and Chrome extension unlock.
- SSH agent protocol and Ed25519-SK/ECDSA-SK signature verification (14 automated tests).

Run the tests with `python test-protocol.py`.
