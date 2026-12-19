package io.github.lyxaaa.taprun

import android.nfc.NfcAdapter
import android.os.Build
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import io.github.lyxaaa.taprun.ui.AppRoot
import io.github.lyxaaa.taprun.ui.TapRunTheme
import kotlinx.coroutines.flow.MutableStateFlow

class MainActivity : ComponentActivity() {
    private var nfc: NfcAdapter? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots / recents thumbnails: output can contain secrets.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        nfc = NfcAdapter.getDefaultAdapter(this)
        setContent { TapRunTheme { AppRoot() } }
    }

    override fun onResume() {
        super.onResume()
        val adapter = nfc
        nfcState.value = when {
            adapter == null -> NfcState.MISSING
            !adapter.isEnabled -> NfcState.OFF
            else -> NfcState.ON
        }
        adapter?.enableReaderMode(
            this,
            { tag -> NfcBus.onTag(tag) { runOnUiThread { buzz() } } },
            NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
            Bundle().apply { putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 5000) },
        )
    }

    override fun onPause() {
        super.onPause()
        nfc?.disableReaderMode(this)
    }

    private fun buzz() {
        val effect = if (Build.VERSION.SDK_INT >= 30) HapticFeedbackConstants.CONFIRM else HapticFeedbackConstants.LONG_PRESS
        window.decorView.performHapticFeedback(effect)
    }

    enum class NfcState { ON, OFF, MISSING }

    companion object {
        val nfcState = MutableStateFlow(NfcState.ON)
    }
}
