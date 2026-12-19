# TapRun

A tiny Android app for running admin scripts on your servers over SSH from your phone, gated by a
FIDO2 security key over NFC.

Write or generate a script anywhere (e.g. an AI coding agent), copy it, open TapRun, **tap your
security key** to unlock, **tap a server card**, check the preview, **Run**. When it finishes,
**Copy result** puts the whole output (plus exit status) on the clipboard to paste back.

It does nothing else on purpose: no terminal, no file manager, no port forwarding, no sync.

## Security model

- **No secret is stored on the phone.** At setup TapRun creates a FIDO2 credential with the
  `hmac-secret` extension on your security key. On every unlock the key computes
  HMAC(secret-inside-the-key, salt) over NFC, and TapRun turns that into an Ed25519 SSH key. The
  private key exists **only in RAM**, and only until the screen turns off. Without the physical key,
  it can't be recreated.
- **Unlock once, run many.** After one tap you can run as many scripts as you like until the phone
  locks (screen off), then the key is wiped from memory. A running script keeps going in a
  foreground service if you lock mid-run.
- **One SSH key per security key.** Enrol a backup key and it gets its own SSH key, so a lost key is
  revoked by deleting its line from `authorized_keys`.
- **Host keys are pinned** on first connect, after you compare the fingerprint. A changed host key
  is refused.
- **Network:** TapRun only opens SSH connections to the hosts you add. No analytics, no update
  checks, no cloud, no Google Play Services. Backups and device transfer are disabled, and
  screenshots of the app are blocked (output can contain secrets).
- On disk (app-private, no-backup storage): the salt, plus per security key its name, credential ID
  and SSH *public* key, and your host list.

What it doesn't protect against: someone who takes your phone **while it's unlocked and TapRun is
unlocked**, or malware with root on the phone during that window.

## Requirements

- Android 9+ with NFC.
- A FIDO2 security key with NFC and `hmac-secret` (e.g. YubiKey 5 NFC, SoloKey, Nitrokey 3,
  Feitian ePass/BioPass NFC, Token2). If the key has a FIDO2 PIN, it's asked for once at setup;
  unlocking never needs it.
- Servers reachable from the phone (same LAN, or a VPN such as WireGuard/Tailscale when away).

## Setup

1. Install the APK from [Releases](../../releases) (check `taprun.apk.sha256`). Release APKs are
   signed with this certificate (`apksigner verify --print-certs taprun.apk`):

   ```
   CN=TapRun
   SHA-256: 4D:F9:2D:37:6D:96:40:81:83:08:62:53:B1:0D:4E:1A:20:00:64:69:88:E7:E3:B2:10:06:6B:31:AD:DC:84:7D
   ```

   v0.1.0 was signed with an earlier, retired key: uninstall it before installing a later version.
2. Open TapRun, name your key, enter its PIN if it has one, tap **Set up**, hold the key to the
   back of the phone.
3. **Settings → Copy all public keys**, then append them to `~/.ssh/authorized_keys` for the user
   each card logs in as (often `root` for admin work).
4. Add a host card: name, address, port, user. On the first run, compare the fingerprint TapRun
   shows with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server, then **Trust and run**.

### Remote command

The script goes to the card's *remote command* on stdin. The default runs bash, or sh if bash is
missing:

```
exec "$(command -v bash || command -v sh)" -s
```

Proxmox example: one card per container, all pointing at the Proxmox host as root:

```
pct exec 101 -- bash -s
```

## Building

```
./gradlew testDebugUnitTest assembleRelease
```

Needs JDK 17 and the Android SDK (platform 35). CI builds every push. Tagged pushes (`v*`) publish a
signed APK to Releases. Signing material comes from repository secrets (`KEYSTORE_B64`,
`KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) and never from the repo.

## Stack

Kotlin + Jetpack Compose (Material 3), a small CTAP2-over-NFC client written for this app
(`fido/`), [sshj](https://github.com/hierynomus/sshj) + BouncyCastle for SSH. No other
dependencies.

## License

MIT
