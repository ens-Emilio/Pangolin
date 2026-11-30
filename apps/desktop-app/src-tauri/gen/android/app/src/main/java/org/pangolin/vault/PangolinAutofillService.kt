package org.pangolin.vault

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import java.security.MessageDigest
import java.util.UUID

internal data class AutofillTarget(
    val username: AssistStructure.ViewNode?,
    val password: AssistStructure.ViewNode,
    val scope: String,
    val label: String,
) {
    val passwordId: AutofillId get() = checkNotNull(password.autofillId)
    val usernameId: AutofillId? get() = username?.autofillId
    val requiredIds: Array<AutofillId> get() = listOfNotNull(usernameId, passwordId).toTypedArray()
}

class PangolinAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val target = request.fillContexts.lastOrNull()?.structure?.let { autofillTarget(this, it) }
        if (target == null || cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }

        val prompt = Intent(this, AutofillUnlockActivity::class.java).apply {
            data = Uri.parse("pangolin-autofill://request/${UUID.randomUUID()}")
            putExtra(AutofillUnlockActivity.SCOPE, target.scope)
        }
        val mutable = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
        val intentSender = PendingIntent.getActivity(this, 0, prompt, PendingIntent.FLAG_ONE_SHOT or mutable).intentSender
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Pangolin · ${target.label}")
        }
        val saveType = SaveInfo.SAVE_DATA_TYPE_PASSWORD or
            (if (target.usernameId != null) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0)
        @Suppress("DEPRECATION")
        val locked = Dataset.Builder(presentation).setAuthentication(intentSender)
        target.requiredIds.forEach { locked.setValue(it, null) }
        callback.onSuccess(
            FillResponse.Builder()
                .addDataset(locked.build())
                .setSaveInfo(SaveInfo.Builder(saveType, target.requiredIds).build())
                .build(),
        )
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val target = request.fillContexts.lastOrNull()?.structure?.let { autofillTarget(this, it) }
        val password = target?.password?.autofillValue?.takeIf { it.isText }?.textValue?.toString()
        if (target == null || password.isNullOrEmpty()) {
            callback.onFailure("Formulário de login indisponível.")
            return
        }
        val username = target.username?.autofillValue?.takeIf { it.isText }?.textValue?.toString().orEmpty()
        try {
            AndroidVault.send(
                this, "save", "scope" to target.scope, "title" to target.label,
                "username" to username, "password" to password,
            )
        } catch (_: Exception) {
            callback.onFailure("Abra e desbloqueie o Pangolin antes de salvar o login.")
            return
        }
        callback.onSuccess()
    }
}

private data class LocatedField(
    val node: AssistStructure.ViewNode,
    val webScope: String?,
)

internal fun autofillTarget(context: Context, structure: AssistStructure): AutofillTarget? {
    val packageName = structure.activityComponent?.packageName ?: return null
    if (packageName == context.packageName) return null

    val fields = ArrayList<LocatedField>()
    fun visit(node: AssistStructure.ViewNode, parentScope: String?) {
        val domain = node.webDomain
        val webScope = if (domain.isNullOrBlank()) parentScope else {
            val scheme = if (Build.VERSION.SDK_INT >= 28) node.webScheme.orEmpty() else ""
            "${scheme.lowercase()}://${domain.lowercase()}"
        }
        if (node.autofillId != null) fields.add(LocatedField(node, webScope))
        for (index in 0 until node.childCount) visit(node.getChildAt(index), webScope)
    }
    for (index in 0 until structure.windowNodeCount) {
        visit(structure.getWindowNodeAt(index).rootViewNode, null)
    }

    val passwords = fields.filter { isPassword(it.node) }
    val focused = fields.firstOrNull { it.node.isFocused }
    val candidates = if (focused == null) passwords else passwords.filter { it.webScope == focused.webScope }
    val field = candidates.firstOrNull { it.node.isFocused } ?: candidates.singleOrNull() ?: return null
    val usernames = fields.filter { it.webScope == field.webScope && isUsername(it.node) }
    val username = usernames.firstOrNull { it.node.isFocused } ?: usernames.singleOrNull()

    val signature = signingIdentity(context, packageName) ?: return null
    val app = runCatching {
        context.packageManager.getApplicationLabel(context.packageManager.getApplicationInfo(packageName, 0)).toString()
    }.getOrDefault(packageName)
    val scope = Uri.Builder().scheme("androidapp").authority(packageName).appendPath(signature).apply {
        field.webScope?.let { appendPath(it) }
    }.build().toString()
    val label = if (field.webScope == null) app else "$app · ${field.webScope}"
    return AutofillTarget(username?.node, field.node, scope, label)
}

private fun isPassword(node: AssistStructure.ViewNode): Boolean {
    val type = node.inputType
    val inputClass = type and InputType.TYPE_MASK_CLASS
    val variation = type and InputType.TYPE_MASK_VARIATION
    return node.autofillHints?.contains(View.AUTOFILL_HINT_PASSWORD) == true ||
        (inputClass == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)) ||
        (inputClass == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)
}

private fun isUsername(node: AssistStructure.ViewNode): Boolean {
    val hints = node.autofillHints.orEmpty()
    val type = node.inputType
    val variation = type and InputType.TYPE_MASK_VARIATION
    return hints.any { it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS } ||
        (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS))
}

@Suppress("DEPRECATION")
private fun signingIdentity(context: Context, packageName: String): String? = runCatching {
    val signatures = if (Build.VERSION.SDK_INT >= 28) {
        context.packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            .signingInfo?.apkContentsSigners
    } else {
        context.packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
    }.orEmpty()
    if (signatures.isEmpty()) return null
    signatures.map { signature ->
        MessageDigest.getInstance("SHA-256").digest(signature.toByteArray()).joinToString("") { "%02x".format(it) }
    }.sorted().joinToString(".")
}.getOrNull()
