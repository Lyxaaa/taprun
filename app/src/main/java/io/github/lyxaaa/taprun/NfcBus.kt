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
        data class Failed(val message: String, val retry: Boolean = true) : Status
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

    /** Called on the NFC binder thread by reader mode. */
    fun onTag(tag: Tag, onSuccess: () -> Unit) {
        val work = task ?: return
        val iso = IsoDep.get(tag)
        if (iso == null) {
            _status.value = Status.Failed("That NFC tag isn't a FIDO2 security key.")
            return
        }
        _status.value = Status.Working
        try {
            iso.connect()
            iso.timeout = 15_000
            val ctap = Ctap2 { apdu -> iso.transceive(apdu) }
            ctap.select()
            work(ctap)
            if (task === work) task = null
            _status.value = Status.Idle
            onSuccess()
        } catch (e: TagLostException) {
            _status.value = Status.Failed("Lost contact with the key. Hold it still against the phone until it buzzes.")
        } catch (e: Exception) {
            // Never resend a PIN on the next tap: each wrong one burns one of the key's few tries.
            val pinProblem = e is PinException || (e is CtapException && CtapException.isPinError(e.code))
            if (pinProblem && task === work) task = null
            _status.value = Status.Failed(e.message ?: e.javaClass.simpleName, retry = !pinProblem)
        } finally {
            runCatching { iso.close() }
        }
    }
}
