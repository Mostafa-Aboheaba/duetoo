package com.dutoo.dutoo.protocol

import android.content.Context
import android.util.Base64
import org.json.JSONObject

/** Pinned Mac identity keys in private SharedPreferences (excluded from backup by rules). */
class PrefsHostPinStore(
    context: Context,
    prefsName: String = "duetoo_pinned_hosts_v2"
) : HostPinStore {
    private val prefs = context.applicationContext.getSharedPreferences(
        prefsName,
        Context.MODE_PRIVATE
    )

    override fun pin(hostId: ByteArray, hostPub: ByteArray, hostName: String) {
        val key = hostId.joinToString("") { "%02x".format(it) }
        val json = JSONObject()
            .put("hostPub", Base64.encodeToString(hostPub, Base64.NO_WRAP))
            .put("hostName", hostName)
            .toString()
        prefs.edit().putString(key, json).apply()
    }

    override fun lookup(hostId: ByteArray): Pair<ByteArray, String>? {
        val key = hostId.joinToString("") { "%02x".format(it) }
        val raw = prefs.getString(key, null) ?: return null
        val json = JSONObject(raw)
        val pub = Base64.decode(json.getString("hostPub"), Base64.NO_WRAP)
        return pub to json.getString("hostName")
    }

    override fun forget(hostId: ByteArray) {
        val key = hostId.joinToString("") { "%02x".format(it) }
        prefs.edit().remove(key).apply()
    }

    override fun forgetAll() {
        prefs.edit().clear().apply()
    }
}
