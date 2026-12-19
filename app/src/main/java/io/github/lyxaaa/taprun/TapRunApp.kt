package io.github.lyxaaa.taprun

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import io.github.lyxaaa.taprun.ssh.Hosts
import io.github.lyxaaa.taprun.vault.Vault
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security

class TapRunApp : Application() {
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) Vault.lock()
        }
    }

    override fun onCreate() {
        super.onCreate()
        // Android ships a cut-down provider named "BC"; sshj needs the real one (Ed25519 etc.).
        Security.removeProvider("BC")
        Security.addProvider(BouncyCastleProvider())

        Vault.init(this)
        Hosts.init(this)

        // Locking the phone always turns the screen off: that's our "device locked" signal.
        // If the process dies, the key (RAM only) goes with it.
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(screenOff, filter, RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(screenOff, filter)
        }
    }
}
