<p align="center"><img src="screens/torus-authenticator-icon.svg" width="96" height="96" alt="Torus Authenticator icon"></p>

<h1 align="center">Torus Authenticator</h1>

<p align="center"><b>Two-step login codes, offline and locked.</b><br>A free Android app. No adverts, no tracking, no account.</p>

<p align="center"><a href="https://torusapps.com/torus-authenticator/"><b>Download Torus Authenticator APK</b></a> &nbsp;·&nbsp; <a href="https://torusapps.com/apps/">All Torus apps</a> &nbsp;·&nbsp; <a href="https://torusapps.com/torus-authenticator/privacy/">Privacy policy</a></p>

<p align="center"><img src="screens/torus-authenticator-1.webp" width="220" alt="Your login codes, with the time left on each"> <img src="screens/torus-authenticator-2.webp" width="220" alt="Enter a setup key"> <img src="screens/torus-authenticator-3.webp" width="220" alt="Backup"></p>

## Open source

Torus Authenticator is free and open source under the [GNU GPL version 3](LICENSE), with the additional terms in [NOTICE](NOTICE). Anyone can read the code, check what it does and build it themselves.

- **Source code:** the [`TorusAuthenticator/`](TorusAuthenticator/) folder.
- **How it is secured:** [SECURITY.md](SECURITY.md) explains what it protects against and how.
- **Every release is checked:** the [Verify release](../../actions/workflows/verify.yml) workflow builds Torus Authenticator from this code and confirms the published APK matches it file for file (apart from its signature).
- **Forks are welcome,** but they must keep the credit "Based on Torus Authenticator by Jonathan Jackson – torusapps.com" in their About screen, use their own name and icon, and stay under GPL-3.0.
- **Questions and ideas:** [Torus Apps community](https://github.com/CustomGPTer/torus-community/discussions).

### Build it yourself

JDK 21 and the Android SDK:

```
cd TorusAuthenticator
echo "sdk.dir=/path/to/android-sdk" > local.properties
./gradlew assembleRelease
python3 ../.github/verify_apk.py TorusAuthenticator.apk app/build/outputs/apk/release/TorusAuthenticator-release-unsigned.apk
```

Without the signing files the build is left unsigned. The last line compares your build with an APK downloaded from torusapps.com or the Releases page.

## About Torus Authenticator

Torus Authenticator makes the codes that websites ask for at sign-in when two-step verification is on. Scan the QR code a website shows, and a fresh code is ready every 30 seconds.

It has no internet permission, so your accounts can't leave the phone through the app. The vault is encrypted and locks with a PIN of at least six digits, or your fingerprint or face, and encrypted backups go only where you put them.

### Codes

- **Time-based and counter-based:** TOTP and HOTP codes, with SHA-1, SHA-256 and SHA-512.
- **Steam Guard:** Five-character Steam codes.
- **Groups and favourites:** Sort accounts into work, personal or any group you name, and search them.
- **Hide codes until tapped:** For when someone might be looking over your shoulder.
- **Eight languages:** English, French, Spanish, German, Portuguese (Brazil), Russian, Hindi and Simplified Chinese. It follows your phone, or pick one in Settings > Language.

### Moving in

- **Google Authenticator:** Scan its transfer QR codes, one after another.
- **Aegis and 2FAS:** Open their backups, including password-protected Aegis files.
- **Review before saving:** See every account first and choose what to keep.
- **Recovery codes:** Keep each site's backup codes with its account and mark them used.

### Keeping them safe

- **Encrypted backups:** A password-protected .torus2fa file, saved and then checked.
- **Automatic backups:** An encrypted copy after every change, in the folder you choose.
- **Locks itself:** When you leave the app or turn the screen off.
- **Private screen:** Hidden from screenshots and the recent apps view.

## Download the Torus Authenticator APK

- **Official download:** [torusapps.com/torus-authenticator](https://torusapps.com/torus-authenticator/), with the app's release notes and privacy X-ray.
- **From GitHub:** the APK is attached to each release on the [Releases page](https://github.com/CustomGPTer/torus-authenticator/releases).
- **Needs:** Android 11 or later. **Works on:** phones, tablets, foldables.
- **On Appteka:** Torus Apps is [user number 605689](https://appteka.store/profile/605689). That account belongs to Jonathan Jackson, who made this app.
- **Updates:** the free [Torus Apps](https://torusapps.com/torusapps/) app installs every Torus app and keeps them up to date.

## Privacy

| Adverts | Trackers | Account |
| :---: | :---: | :---: |
| None | None | None |

Full details: [privacy policy](https://torusapps.com/torus-authenticator/privacy/) and [terms of use](https://torusapps.com/torus-authenticator/terms/).

---

Developed by Jonathan Jackson · [hello@torusapps.com](mailto:hello@torusapps.com)
