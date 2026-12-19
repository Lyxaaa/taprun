package io.github.lyxaaa.taprun.vault

import android.content.Context
import android.util.Base64
import io.github.lyxaaa.taprun.fido.Ctap2
import io.github.lyxaaa.taprun.fido.CtapException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import net.schmizz.sshj.userauth.keyprovider.KeyProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

open class VaultException(message: String) : Exception(message)

/** A PIN problem: the user has to change the input before trying again, so the tap isn't retried. */
class PinException(message: String) : VaultException(message)

/**
 * TapRun keeps **no secret on the phone**. Each enrolled security key holds a FIDO2 credential with
 * the hmac-secret extension; on unlock the key computes HMAC(CredRandom, salt), and that output is
 * turned into an Ed25519 SSH key ([SshKey.seedFromHmacSecret]). The SSH private key therefore only
 * exists in RAM between unlock and [lock] (screen off), and can't be recreated without the
 * physical key. Each security key gives its own SSH key, so a lost key can be revoked by removing
 * its line from `authorized_keys`.
 *
 * On disk (no-backup app storage): the salt, and per key its label, credential ID and public key.
 */
object Vault {
    const val RP_ID = "taprun:vault"

    enum class State { EMPTY, LOCKED, UNLOCKED }

    class Key(val label: String, val credentialId: ByteArray, val publicKey: ByteArray, val added: Long) {
        val comment: String
            get() = "taprun-" + label.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').ifEmpty { "key" }
        val authorizedKey: String get() = SshKey.authorizedKey(publicKey, comment)
        val fingerprint: String get() = SshKey.fingerprint(SshKey.blob(publicKey))
    }

    private class Data(val salt: ByteArray, val keys: List<Key>)

    private lateinit var file: File
    private var data: Data? = null

    @Volatile private var seed: ByteArray? = null
    @Volatile private var active: Key? = null

    private val _state = MutableStateFlow(State.EMPTY)
    val state: StateFlow<State> = _state
    private val _keys = MutableStateFlow<List<Key>>(emptyList())
    val keys: StateFlow<List<Key>> = _keys
    private val _activeKey = MutableStateFlow<Key?>(null)
    val activeKey: StateFlow<Key?> = _activeKey

    fun init(context: Context) {
        file = File(context.noBackupFilesDir, "vault.json")
        data = runCatching { load() }.getOrNull()
        publish()
    }

    /** First enrolment, or adding a backup key (requires the vault to be unlocked). */
    @Synchronized
    fun enroll(ctap: Ctap2, label: String, pin: String?) {
        val existing = data
        if (existing != null && seed == null) throw VaultException("Unlock TapRun first.")
        val info = ctap.getInfo()
        if ("hmac-secret" !in info.extensions) {
            throw VaultException("This security key doesn't support the hmac-secret extension, which TapRun needs.")
        }
        if (existing != null) {
            // Refuse a key that is already enrolled: it would answer for one of the existing credentials.
            val already = try {
                ctap.hmacSecret(RP_ID, existing.keys.map { it.credentialId }, existing.salt); true
            } catch (e: CtapException) {
                if (e.code != CtapException.NO_CREDENTIALS) throw e
                false
            }
            if (already) throw VaultException("This security key is already enrolled.")
        }
        val salt = existing?.salt ?: Ctap2.random(32)
        var credentialId: ByteArray? = null
        var result: Ctap2.HmacResult? = null
        pending?.let { id ->
            // Second tap of a two-tap setup: finish with the credential made on the first tap.
            try {
                result = ctap.hmacSecret(RP_ID, listOf(id), salt)
                credentialId = id
            } catch (e: CtapException) {
                if (e.code != CtapException.NO_CREDENTIALS) throw e
                // A different key than on the first tap: start over with this one.
            }
            pending = null
        }
        if (result == null) {
            val id = makeCredential(ctap, info, pin)
            try {
                // Presence was just shown for makeCredential in this same tap.
                result = ctap.hmacSecret(RP_ID, listOf(id), salt, up = false)
                credentialId = id
            } catch (e: CtapException) {
                if (e.code == CtapException.NO_CREDENTIALS) throw e
                pending = id
                throw VaultException("Almost done: take the key away from the phone, then tap it again to finish setup.")
            }
        }
        finishEnroll(existing, label, credentialId!!, salt, result!!)
    }

    /** A credential made on a first tap whose hmac-secret the key wouldn't give in that same tap. */
    @Volatile private var pending: ByteArray? = null

    private fun finishEnroll(existing: Data?, label: String, credentialId: ByteArray, salt: ByteArray, result: Ctap2.HmacResult) {
        val newSeed = SshKey.seedFromHmacSecret(result.output).also { result.output.fill(0) }
        val n = (existing?.keys?.size ?: 0) + 1
        val key = Key(label.trim().ifEmpty { "Security key $n" }, credentialId, SshKey.publicKey(newSeed), System.currentTimeMillis())
        save(Data(salt, (existing?.keys ?: emptyList()) + key))
        if (existing == null) {
            seed = newSeed; active = key
        } else {
            newSeed.fill(0)
        }
        publish()
    }

    /**
     * Every wrong PIN uses up one of the key's few PIN tries (usually 8; at 0 the FIDO2 app must be
     * reset, wiping its passkeys). So: skip the PIN whenever the key allows it (CTAP 2.1
     * makeCredUvNotRqd, fine for a non-discoverable credential), check the tries left before using
     * it, and make one attempt per tap.
     */
    private fun makeCredential(ctap: Ctap2, info: Ctap2.Info, pin: String?): ByteArray {
        val hasPin = info.options["clientPin"] == true
        if (!hasPin || info.options["makeCredUvNotRqd"] == true) {
            try {
                return ctap.makeCredential(RP_ID, null)
            } catch (e: CtapException) {
                if (!hasPin || e.code != CtapException.PIN_REQUIRED) throw e
            }
        }
        if (pin.isNullOrEmpty()) throw PinException("This security key needs its PIN to set up TapRun. Enter it, then tap again.")
        val left = ctap.pinRetries()
        if (left <= 2) {
            throw PinException(
                "This key has only $left PIN ${if (left == 1) "try" else "tries"} left, so TapRun won't use the PIN. " +
                    "Enter the correct PIN once on a computer (e.g. Yubico Authenticator), which resets the count, then try again.",
            )
        }
        try {
            return ctap.makeCredential(RP_ID, pin)
        } catch (e: CtapException) {
            if (e.code != CtapException.PIN_INVALID) throw e
            val now = runCatching { ctap.pinRetries() }.getOrNull()
            throw PinException("Wrong PIN." + (now?.let { " $it ${if (it == 1) "try" else "tries"} left before the key blocks its PIN." } ?: ""))
        }
    }

    @Synchronized
    fun unlock(ctap: Ctap2) {
        val d = data ?: throw VaultException("TapRun isn't set up yet.")
        val result = ctap.hmacSecret(RP_ID, d.keys.map { it.credentialId }, d.salt)
        val key = result.credentialId?.let { id -> d.keys.firstOrNull { it.credentialId.contentEquals(id) } }
            ?: d.keys.singleOrNull()
            ?: throw VaultException("The security key answered with an unknown credential.")
        val newSeed = SshKey.seedFromHmacSecret(result.output).also { result.output.fill(0) }
        if (!SshKey.publicKey(newSeed).contentEquals(key.publicKey)) {
            newSeed.fill(0)
            throw VaultException("The derived SSH key doesn't match \"${key.label}\". Was the security key reset?")
        }
        seed?.fill(0)
        seed = newSeed; active = key
        publish()
    }

    /** Wipes the SSH key from memory. Called when the screen turns off and from the lock button. */
    @Synchronized
    fun lock() {
        seed?.fill(0)
        seed = null; active = null
        publish()
    }

    /** An SSH identity for one run, or null when locked. */
    @Synchronized
    fun identity(): KeyProvider? {
        val s = seed ?: return null
        val k = active ?: return null
        return SshKey.identity(s, k.publicKey)
    }

    @Synchronized
    fun removeKey(key: Key) {
        val d = data ?: return
        if (seed == null) throw VaultException("Unlock TapRun first.")
        if (key.credentialId.contentEquals(active?.credentialId)) {
            throw VaultException("Unlock with a different key to remove this one.")
        }
        save(Data(d.salt, d.keys.filterNot { it.credentialId.contentEquals(key.credentialId) }))
        publish()
    }

    /** Forgets every enrolment. Host cards are kept. */
    @Synchronized
    fun reset() {
        lock()
        file.delete()
        data = null
        publish()
    }

    private fun publish() {
        _keys.value = data?.keys ?: emptyList()
        _activeKey.value = active
        _state.value = when {
            data == null -> State.EMPTY
            seed != null -> State.UNLOCKED
            else -> State.LOCKED
        }
    }

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun unb64(s: String) = Base64.decode(s, Base64.NO_WRAP)

    private fun load(): Data? {
        if (!file.exists()) return null
        val o = JSONObject(file.readText())
        val arr = o.getJSONArray("keys")
        val keys = (0 until arr.length()).map {
            val k = arr.getJSONObject(it)
            Key(k.getString("label"), unb64(k.getString("credentialId")), unb64(k.getString("publicKey")), k.optLong("added"))
        }
        if (keys.isEmpty()) return null
        return Data(unb64(o.getString("salt")), keys)
    }

    private fun save(d: Data) {
        val o = JSONObject()
            .put("version", 1)
            .put("rpId", RP_ID)
            .put("salt", b64(d.salt))
            .put(
                "keys",
                JSONArray(
                    d.keys.map {
                        JSONObject()
                            .put("label", it.label)
                            .put("credentialId", b64(it.credentialId))
                            .put("publicKey", b64(it.publicKey))
                            .put("added", it.added)
                    },
                ),
            )
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(o.toString(2))
        if (!tmp.renameTo(file)) throw VaultException("Couldn't save enrolment.")
        data = d
    }
}
