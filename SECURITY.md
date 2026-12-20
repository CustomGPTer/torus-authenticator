# Torus Authenticator security

This page explains how Torus Authenticator protects your two-step codes, in plain terms, with pointers to the code so anyone can check it.

## What it protects against

- **Someone picking up your phone.** The app opens only with your PIN, with optional fingerprint unlock.
- **Someone copying the app's files.** Your accounts are stored encrypted.
- **Leaks through the system.** Screens are hidden from screenshots and the recent-apps preview, copied codes are cleared from the clipboard after about 30 seconds, and Android backup is switched off.
- **Leaks over the network.** It has no internet permission, so your secrets can't be sent anywhere.

## How accounts are encrypted

1. **Your PIN is stretched with Argon2id** (32 MiB of memory, 3 passes, a random salt) (`Crypto.kt`, `Storage.kt`).
2. **Accounts are encrypted with AES-256-GCM** (`Crypto.kt`, `Storage.kt`).
3. **Fingerprint unlock uses Android Keystore**, with a key that needs your fingerprint to be used (`Storage.kt`).
4. **Backups are encrypted** with a password you choose, stretched with Argon2id (64 MiB, 3 passes), and it can read Aegis, 2FAS and Google Authenticator exports (`Storage.kt`, `Imports.kt`).

The camera is used only to scan QR codes.

Codes follow the TOTP and HOTP standards (RFC 6238 and RFC 4226) (`Otp.kt`).

## Check the APK matches this code

Every release is checked automatically: the **Verify release** workflow builds Torus Authenticator from this source and compares every file inside the published APK with its own build. The only files allowed to differ are the signature files, which only the original signing key can make. You can run the same check yourself with `.github/verify_apk.py`.

## Reporting a problem

If you find a security problem, please email **hello@torusapps.com** with "Torus Authenticator security" in the subject, rather than opening a public issue. Reports are read by the developer, and confirmed issues are fixed and credited (with your permission) on torusapps.com.
