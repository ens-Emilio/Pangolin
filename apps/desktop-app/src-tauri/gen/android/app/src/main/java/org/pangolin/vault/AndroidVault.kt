package org.pangolin.vault

import android.content.Context
import androidx.annotation.Keep
import java.io.File
import org.json.JSONObject

internal object AndroidVault {
    init {
        System.loadLibrary("pangolin_desktop")
    }

    @Keep
    private external fun exchange(path: String, payload: String): String

    fun send(context: Context, type: String, vararg values: Pair<String, String>): JSONObject {
        val file = File(context.dataDir, "vault.pangolin.json")
        val request = JSONObject().put("type", type)
        values.forEach { (key, value) -> request.put(key, value) }
        val response = JSONObject(exchange(file.absolutePath, request.toString()))
        if (response.has("error")) error(response.getString("error"))
        return response
    }
}
