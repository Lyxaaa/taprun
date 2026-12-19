# Handoff: TapRun v0.1 (work in progress, 2026-12-19)

Notes for the next agent session. Delete this file once v0.1.0 is released.

## Goal (owner's requirements)
A **very slim**, **public, generic** Android app to run admin scripts over SSH from the phone:
1. **Hardware security key required**: unlock with a FIDO2 key over NFC, then run any number of
   scripts until the phone locks (screen off). Owner's extra wish: SSH keys **never stored on the
   device**, and **no network traffic except to the chosen SSH server**.
2. **Tap a card** (one per server/container) → **run from clipboard** (with a preview) → **Copy
   result** (the entire output of the last run). No terminal UI.
Workflow: an AI coding agent writes the script, the owner copies it and runs it in TapRun.

## Design decisions already made
- **No secret on disk**: FIDO2 `hmac-secret`. Credential non-discoverable, RP ID `taprun:vault`, one
  global salt. Unlock = getAssertion with an allowList of all enrolled credentials →
  HMAC(output, "taprun ssh-ed25519 v1") = Ed25519 seed, RAM only, wiped on `ACTION_SCREEN_OFF`
  (`TapRunApp`). Each security key = its own SSH key (revoke per key). Unlock never uses the PIN;
  makeCredential uses PIN protocol 1 if the key needs it.
- Own minimal CTAP2-over-NFC client (`fido/Ctap2.kt`, `fido/Cbor.kt`): short-APDU chaining, GET
  RESPONSE. No yubikit and no Play Services FIDO (they'd need an RP domain / assetlinks).
- SSH: sshj **0.41.2** (0.50.0 was only 10 days old) + bcprov 1.84. Android's stub "BC" provider is
  replaced in `TapRunApp`. Identity built in memory via `Ed25519KeyFactory` + `KeyPairWrapper`, no
  PEM text. Host keys TOFU-pinned per card, and a changed key is refused.
- Script goes to the card's remote command on stdin. Default: `exec "$(command -v bash || command -v sh)" -s`.
  Proxmox CT via host: `pct exec <id> -- bash -s`.
- A foreground service (`dataSync`) runs only during a run. `FLAG_SECURE` is on, backups are off,
  data lives in `noBackupFilesDir`.
- Stack: Kotlin 2.0.21, AGP 8.7.3, Gradle 8.11.1 (wrapper with sha256), compileSdk/targetSdk 35,
  minSdk 28, Compose BOM 2024.12.01. Package `io.github.lyxaaa.taprun`. MIT.
- Repo is **public** at the owner's explicit request (an exception to "all repos private"). Keep it
  generic: no personal hostnames/IPs/emails. Commit as `Lyxaaa <Lyxaaa@users.noreply.github.com>`.

## Remaining steps
1. ~~Make it build + tests pass~~ **done** (see Status). To rebuild locally:
   `docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp -e GRADLE_USER_HOME=/gh -v <cache>:/gh -v $PWD:/w -w /w ghcr.io/cirruslabs/android-sdk:35 ./gradlew --no-daemon testDebugUnitTest assembleDebug assembleRelease`
   (or just push and use CI: GitHub-hosted runners are free on public repos). Expect R8 to need
   extra `-dontwarn`/`-keep` lines in `app/proguard-rules.pro` for sshj/BouncyCastle.
2. ~~SSH end-to-end test~~ **done once** (re-run after SSH changes): (`SshTest.endToEndAgainstSshd`, skipped unless `TAPRUN_TEST_SSH=host:port`):
   run the unit tests once to write `app/build/test-pubkey.txt`, then start a throwaway sshd
   container (e.g. alpine + openssh, `PermitRootLogin prohibit-password`, that key in
   `/root/.ssh/authorized_keys`, bash installed). Re-run with `TAPRUN_TEST_SSH` set, on the same
   docker network.
3. ~~**Signing key**~~ **done** (cert SHA-256 in README; CI refuses to release an APK not signed with it): generate a release keystore with `keytool` (CN=TapRun, no personal info, RSA 4096,
   validity 10000 days). Set repo secrets `KEYSTORE_B64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`
   with `gh secret set`. Give the owner the keystore + password to keep in their password manager (losing
   it means users must uninstall to update). Don't leave it on the CT afterwards. Put the cert SHA-256
   in the README so people can verify.
4. ~~Merge to `main`~~ **done**, tag `v0.1.0`. CI attaches `taprun.apk` + `.sha256` to the release.
5. **Owner's on-device test** (they must do this, needs the phone + key): install the APK, set up,
   add a host card and one `pct exec` card, put the public key in the target user's
   `authorized_keys` (the owner does that themselves),
   trust the fingerprint, run `uname -a; id`, Copy result, lock the phone, confirm it asks for the
   key again. Fix whatever the real hardware shows (likeliest: NFC timing/chaining quirks on a given
   key, the R8-stripped BC algorithms at runtime).
6. Cleanup: remove build dirs, throwaway containers/images, and this file.

## Status (2026-12-19)
- `testDebugUnitTest`: Cbor 3/3, Ctap2 4/4 (against a software authenticator: chaining, GET RESPONSE,
  PIN protocol 1, hmac-secret, multi-credential allowList), SshTest 2/2 incl. end-to-end vs a real
  OpenSSH server (TOFU, pinned run, stdout+stderr, UTF-8, exit status, default command, changed key refused).
  The derived public key's fingerprint matches `ssh-keygen -lf`.
- `assembleDebug` and `assembleRelease` (R8) build. Release APK ~6.1 MB, unsigned until secrets exist.
- **Not yet verified on real hardware** (NFC + real security key + Compose UI on a phone). Next: steps 3–5.
- CI workflow written but not yet run.
