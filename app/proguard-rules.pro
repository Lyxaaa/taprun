# sshj and BouncyCastle look up algorithm implementations reflectively by class name.
-keep class net.schmizz.** { *; }
-keep class com.hierynomus.** { *; }
-keep class org.bouncycastle.jcajce.provider.** { *; }
-keep class org.bouncycastle.jce.provider.** { *; }

# Optional/desktop-only bits referenced by these libraries but never used on Android.
-dontwarn javax.naming.**
-dontwarn javax.security.auth.**
-dontwarn org.ietf.jgss.**
-dontwarn org.slf4j.**
-dontwarn sun.security.**
-dontwarn com.jcraft.jzlib.**
-dontwarn org.bouncycastle.**
