# CRACK IT — Android shell

A WebView shell with three platform guarantees:

1. **No `INTERNET` permission.** The OS refuses every socket, so the app cannot send
   data out. Check this in the built APK:
   `aapt dump permissions app-release.apk` must list only what the shell needs, and
   never `android.permission.INTERNET`.
2. **`FLAG_SECURE`.** Screenshots, screen recording and the recent-apps preview show a
   black window.
3. **Asset-only WebView.** `blockNetworkLoads = true` and a `WebViewClient` that returns
   HTTP 403 for every non-`file://` request.

## Build (needs Android Studio or the Android SDK — not available in the web workspace)

```bash
cd native/android
mkdir -p app/src/main/assets/www
cp -r ../../index.html ../../css ../../js ../../fonts app/src/main/assets/www/
./gradlew assembleRelease
```

You also need a Gradle wrapper (`gradle wrapper`), a keystore for signing, and
`app/proguard-rules.pro`.

## Known limits of this shell

* IndexedDB is the WebView's store; it is not encrypted by the OS. The record inside it
  is ciphertext, which is what matters.
* The KDF runs as WebAssembly inside the WebView. For a government-grade build, move
  Argon2id into the native layer and keep the `.key` file in the Android Keystore or on
  removable media.
* This scaffold has **not** been compiled or run. Test it on a real device before use.
