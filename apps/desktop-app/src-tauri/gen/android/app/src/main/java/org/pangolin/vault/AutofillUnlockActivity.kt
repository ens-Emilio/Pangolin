package org.pangolin.vault

import android.app.Activity
import android.app.AlertDialog
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.text.InputType
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.EditText
import android.widget.RemoteViews
import org.json.JSONArray

class AutofillUnlockActivity : Activity() {
    companion object {
        internal const val SCOPE = "org.pangolin.vault.AUTOFILL_SCOPE"
    }

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val structure = intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        val target = structure?.let { autofillTarget(this, it) }
        if (target == null || target.scope != intent.getStringExtra(SCOPE)) {
            finish()
            return
        }

        try {
            if (AndroidVault.send(this, "status").getBoolean("unlocked")) {
                showMatches(target)
                return
            }
        } catch (_: Exception) {
            finish()
            return
        }
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            hint = "Senha mestra"
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Desbloquear Pangolin")
            .setMessage(target.label)
            .setView(input)
            .setNegativeButton(android.R.string.cancel) { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .setPositiveButton("Desbloquear", null)
            .create()
        dialog.setOnShowListener {
            val button = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            button.setOnClickListener {
                val password = input.text.toString()
                if (password.isEmpty()) return@setOnClickListener
                button.isEnabled = false
                input.text.clear()
                Thread {
                    val unlocked = runCatching {
                        AndroidVault.send(this, "unlock", "password" to password)
                    }.isSuccess
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        if (unlocked) {
                            dialog.dismiss()
                            showMatches(target)
                        } else {
                            input.error = "Senha incorreta ou cofre indisponível"
                            button.isEnabled = true
                        }
                    }
                }.start()
            }
        }
        dialog.show()
    }

    private fun showMatches(target: AutofillTarget) {
        val items = try {
            AndroidVault.send(this, "list", "scope" to target.scope).getJSONArray("items")
        } catch (_: Exception) {
            JSONArray()
        }
        val builder = AlertDialog.Builder(this)
            .setTitle(target.label)
            .setNegativeButton(android.R.string.cancel) { _, _ -> finish() }
            .setOnCancelListener { finish() }
        if (items.length() == 0) {
            builder.setMessage("Nenhum login salvo para este aplicativo e formulário.").show()
            return
        }
        val labels = Array(items.length()) { index ->
            items.getJSONObject(index).getString("username").ifBlank { "Login ${index + 1}" }
        }
        builder.setItems(labels) { _, index ->
            val selected = items.getJSONObject(index)
            val item = try {
                AndroidVault.send(this, "credential", "scope" to target.scope, "id" to selected.getString("id"))
            } catch (_: Exception) {
                finish()
                return@setItems
            }
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, labels[index])
            }
            @Suppress("DEPRECATION")
            val dataset = Dataset.Builder(presentation)
            target.usernameId?.let { dataset.setValue(it, AutofillValue.forText(item.getString("username"))) }
            dataset.setValue(target.passwordId, AutofillValue.forText(item.getString("password")))
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build()))
            finish()
        }.show()
    }
}
