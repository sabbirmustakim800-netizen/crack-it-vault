# CRACK IT — Android app

A WebView shell around the same web app, built as an installable `.apk`. No Play Store,
no browser install.

What the platform guarantees:

1. **No `INTERNET` permission.** The OS refuses every socket, so the app cannot send data
   out, even if its code changes. Check a built APK:
   `aapt dump permissions crack-it-vault-2.1.0-android.apk` must not list
   `android.permission.INTERNET`.
2. **`FLAG_SECURE`.** Screenshots, screen recording and the recent-apps preview show a
   black window.
3. **Assets only.** The page is served from the bundled files through `WebViewAssetLoader`
   on `https://appassets.androidplatform.net`, and every other request is answered with
   HTTP 403. The vault page needs a secure origin: a `file://` page has no WebCrypto and
   no IndexedDB on Android.

## Build

Needs a JDK 17+ and the Android SDK (platform 34, build-tools 34.0.0). The Gradle wrapper
is in this folder.

```bash
cd native/android
node ../../tools/pack-android.mjs          # copies the web app into app/src/main/assets/www
export ANDROID_HOME=/path/to/android-sdk
./gradlew assembleDebug                    # for a quick test on your own phone
./gradlew assembleRelease                  # unsigned release build
```

Then sign the release build (a debug build is debuggable — do not hand it to other people):

```bash
zipalign -p -f 4 app/build/outputs/apk/release/app-release-unsigned.apk aligned.apk
apksigner sign --ks your.jks --ks-key-alias crackit --out crack-it-vault-2.1.0-android.apk aligned.apk
apksigner verify crack-it-vault-2.1.0-android.apk
```

Keep the keystore and its password. Android refuses an update signed with a different key,
so a lost keystore means a reinstall with a new app id.

## Install on the phone

1. Copy the `.apk` to the phone (cable, `adb install`, or a download).
2. Open the file. Android asks to allow installs from that app or browser — allow it.
3. Start **CRACK IT**.

The vault lives in the app's own storage, separate from any browser tab. The `.crackit` /
`.ckt` file you export is the backup; the app folder is not portable.

## Limits

- **Not on the Play Store**, and the APK is signed with a key made for this release only.
- **The KDF runs as WebAssembly inside the WebView.** A build for a security team should
  move Argon2id into the native layer and keep the `.key` file in the Android Keystore or
  on removable media.
- **The build was packed, signed and inspected here, but not run on a phone.** Start it
  once on your own device before you trust it with real documents.
- The WebView is the system WebView. Keep the phone updated: an old WebView is an old
  engine with old bugs.
