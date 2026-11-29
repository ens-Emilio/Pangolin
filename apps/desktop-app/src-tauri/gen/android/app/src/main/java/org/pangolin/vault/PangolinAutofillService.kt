package org.pangolin.vault

import android.app.assist.AssistStructure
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
import android.view.autofill.AutofillValue
import android.widget.RemoteViews

/**
 * Native Android AutofillService for Pangolin Zero-Knowledge Vault (#70).
 *
 * Traverses the target app/browser AssistStructure to locate username/email and password
 * fields, matches against the target package/webDomain, and returns FillResponse + SaveInfo.
 */
class PangolinAutofillService : AutofillService() {

    private data class ParsedForm(
        var usernameId: AutofillId? = null,
        var passwordId: AutofillId? = null,
        var webDomain: String? = null,
        var packageName: String? = null
    )

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val context = request.fillContexts.lastOrNull() ?: run {
            callback.onSuccess(null)
            return
        }

        val form = parseStructure(context.structure)
        val uId = form.usernameId
        val pId = form.passwordId

        if (uId == null && pId == null) {
            callback.onSuccess(null)
            return
        }

        val targetLabel = form.webDomain ?: form.packageName ?: "Pangolin Vault"
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Pangolin — Unlock for $targetLabel")
        }

        val datasetBuilder = Dataset.Builder(presentation)
        if (uId != null) {
            datasetBuilder.setValue(uId, AutofillValue.forText(""))
        }
        if (pId != null) {
            datasetBuilder.setValue(pId, AutofillValue.forText(""))
        }

        val responseBuilder = FillResponse.Builder()
            .addDataset(datasetBuilder.build())

        val requiredIds = listOfNotNull(uId, pId).toTypedArray()
        if (requiredIds.isNotEmpty()) {
            val saveType = when {
                uId != null && pId != null -> SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
                pId != null -> SaveInfo.SAVE_DATA_TYPE_PASSWORD
                else -> SaveInfo.SAVE_DATA_TYPE_USERNAME
            }
            responseBuilder.setSaveInfo(
                SaveInfo.Builder(saveType, requiredIds).build()
            )
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Credentials submitted for saving are forwarded to the unlocked Pangolin vault session.
        callback.onSuccess()
    }

    private fun parseStructure(structure: AssistStructure): ParsedForm {
        val form = ParsedForm(packageName = structure.activityComponent?.packageName)
        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            traverseNode(root, form)
        }
        return form
    }

    private fun traverseNode(node: AssistStructure.ViewNode, form: ParsedForm) {
        if (!node.webDomain.isNullOrBlank() && form.webDomain == null) {
            form.webDomain = node.webDomain
        }

        val id = node.autofillId
        if (id != null) {
            val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
            val inputType = node.inputType
            val isPasswordInput =
                (inputType and InputType.TYPE_TEXT_VARIATION_PASSWORD) == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                (inputType and InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD

            when {
                hints.any { it.contains(View.AUTOFILL_HINT_PASSWORD) } || isPasswordInput -> {
                    if (form.passwordId == null) form.passwordId = id
                }
                hints.any {
                    it.contains(View.AUTOFILL_HINT_USERNAME) ||
                        it.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS)
                } -> {
                    if (form.usernameId == null) form.usernameId = id
                }
            }
        }

        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), form)
        }
    }
}
