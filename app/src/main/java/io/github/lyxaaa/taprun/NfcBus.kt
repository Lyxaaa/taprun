package io.github.lyxaaa.taprun

import android.nfc.Tag
import android.nfc.TagLostException
import android.nfc.tech.IsoDep
import io.github.lyxaaa.taprun.fido.Ctap2
import io.github.lyxaaa.taprun.fido.CtapException
import io.github.lyxaaa.taprun.vault.PinException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Hands the next security-key tap to whichever screen is waiting for one. */
object NfcBus {
    sealed interface Status {
        data object Idle : Status
        data object Waiting : Status
        data object Working : Status
        /** [retry]: still waiting for another tap. False when the input must change first (PIN errors). */
        data class Failed(val message: String, val retry: Boolean = true, val details: String = "") : Status
    }

    private val _status = MutableStateFlow<Status>(Status.Idle)
    val status: StateFlow<Status> = _status

    @Volatile private var task: ((Ctap2) -> Unit)? = null

    /** Waits for a tap and runs [work] against the key. On failure it keeps waiting so the user can tap again. */
    fun request(work: (Ctap2) -> Unit) {
        task = work
        _status.value = Status.Waiting
    }

    fun cancel() {
        task = null
        _status.value = Status.Idle
    }

    /** For "Copy details": app version, the key's answers step by step, and the error. No secrets. */
    private fun details(ctap: Ctap2?, e: Exception, extended: Boolean?, maxLen: Int?): String = buildString {
        appendLine("TapRun ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}), Android ${android.os.Build.VERSION.RELEASE}, ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}")
        appendLine("nfc: extended APDUs=$extended, max transceive=$maxLen")
        ctap?.trace?.forEach { appendLine(it) }
        append("error: ${e.javaClass.simpleName}: ${e.message}")
        if (e is CtapException) append(" (code 0x%02X)".format(e.code))
    }

    /** Called on the NFC binder thread by reader mode. */
    fun onTag(tag: Tag, onSuccess: () -> Unit) {
        val work = task ?: return
        val iso = IsoDep.get(tag)
        if (iso == null) {
            _status.value = Status.Failed("That NFC tag isn't a FIDO2 security key.")
            return
        }
        _status.value = Status.Working
        var ctap: Ctap2? = null
        var ext: Boolean? = null
        var maxLen: Int? = null
        try {
            iso.connect()
            iso.timeout = 15_000
            ext = iso.isExtendedLengthApduSupported
            maxLen = iso.maxTransceiveLength
            val c = Ctap2({ apdu -> iso.transceive(apdu) }, if (iso.isExtendedLengthApduSupported) iso.maxTransceiveLength else 0)
            ctap = c
            c.select()
            work(c)
            if (task === work) task = null
            _status.value = Status.Idle
            onSuccess()
        } catch (e: TagLostException) {
            _status.value = Status.Failed(
                "Lost contact with the key. Hold it still against the phone until it buzzes.",
                details = details(ctap, e, ext, maxLen),
            )
        } catch (e: Exception) {
            // Never resend a PIN on the next tap: each wrong one burns one of the key's few tries.
            val pinProblem = e is PinException || (e is CtapException && CtapException.isPinError(e.code))
            if (pinProblem && task === work) task = null
            _status.value = Status.Failed(e.message ?: e.javaClass.simpleName, retry = !pinProblem, details = details(ctap, e, ext, maxLen))
        } finally {
            runCatching { iso.close() }
        }
    }
}
