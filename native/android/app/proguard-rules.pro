# The shell has no reflection and no serialisation. Keep androidx.webkit intact so the
# asset loader and its callbacks are not removed.
-keep class androidx.webkit.** { *; }
-keep class bd.crackit.vault.** { *; }
