// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app.autofill

import android.app.assist.AssistStructure
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import org.opensecretmanager.vault.IdentityFill

/** Non-secret contact and address parts of an identity form. Government IDs are never autofilled. */
enum class IdentityPart(val said: String) {
    FULL_NAME("full name"),
    TITLE_PREFIX("prefix"),
    FIRST_NAME("first name"),
    MIDDLE_NAME("middle name"),
    LAST_NAME("last name"),
    COMPANY("company"),
    EMAIL("email"),
    PHONE("phone"),
    ADDRESS_1("address line 1"),
    ADDRESS_2("address line 2"),
    ADDRESS_3("address line 3"),
    CITY("city"),
    STATE("state"),
    POSTAL_CODE("postal code"),
    COUNTRY("country"),
}

data class IdentityField(val id: AutofillId, val part: IdentityPart, val type: Int, val options: List<String>)

/**
 * A contact or address form on the screen that asks for non-secret identity
 * fields, found by autofill hints / HTML `autocomplete` or conservative field
 * naming. Prunes hidden/off-screen/cross-origin subtrees and scopes all filled
 * fields to a single window and web origin, matching [CardForm]. Requires at
 * least two distinct identity fields or at least one unambiguous address field
 * so a single email/username login screen is never mistaken for an identity form.
 */
data class IdentityForm(
    val packageName: String,
    val webDomain: String?,
    val webScheme: String?,
    val fields: List<IdentityField>,
    val focused: Boolean = false,
) {
    /** What it asks for, in canonical order, for the fill screen to say. */
    val asks: List<IdentityPart>
        get() = IdentityPart.entries.filter { part -> fields.any { it.part == part } }

    /** Non-secret values of [identity] for the fields that take them: none for what is blank. */
    fun values(identity: IdentityFill): List<Pair<AutofillId, AutofillValue>> =
        fields.mapNotNull { field ->
            val raw = when (field.part) {
                IdentityPart.FULL_NAME -> identity.fullName
                IdentityPart.TITLE_PREFIX -> identity.titlePrefix
                IdentityPart.FIRST_NAME -> identity.firstName
                IdentityPart.MIDDLE_NAME -> identity.middleName
                IdentityPart.LAST_NAME -> identity.lastName
                IdentityPart.COMPANY -> identity.company
                IdentityPart.EMAIL -> identity.email
                IdentityPart.PHONE -> identity.phone
                IdentityPart.ADDRESS_1 -> identity.address1
                IdentityPart.ADDRESS_2 -> identity.address2
                IdentityPart.ADDRESS_3 -> identity.address3
                IdentityPart.CITY -> identity.city
                IdentityPart.STATE -> identity.state
                IdentityPart.POSTAL_CODE -> identity.postalCode
                IdentityPart.COUNTRY -> identity.country
            }.trim()
            if (raw.isEmpty()) return@mapNotNull null
            val value = when (field.type) {
                View.AUTOFILL_TYPE_LIST -> field.options.indexOfFirst { option ->
                    option.trim().equals(raw, ignoreCase = true)
                }.takeIf { it >= 0 }?.let(AutofillValue::forList)
                View.AUTOFILL_TYPE_TEXT -> AutofillValue.forText(raw)
                else -> null
            }
            value?.let { field.id to it }
        }

    fun toBundle() = Bundle().apply {
        putString(PACKAGE, packageName)
        putString(WEB_DOMAIN, webDomain)
        putString(WEB_SCHEME, webScheme)
        putParcelableArrayList(IDS, ArrayList(fields.map { it.id }))
        putIntArray(PARTS, fields.map { it.part.ordinal }.toIntArray())
        putIntArray(TYPES, fields.map { it.type }.toIntArray())
        fields.forEachIndexed { index, field -> putStringArray("$OPTIONS$index", field.options.toTypedArray()) }
    }

    companion object {
        private const val PACKAGE = "identity.package"
        private const val WEB_DOMAIN = "identity.webDomain"
        private const val WEB_SCHEME = "identity.webScheme"
        private const val IDS = "identity.ids"
        private const val PARTS = "identity.parts"
        private const val TYPES = "identity.types"
        private const val OPTIONS = "identity.options."

        private val TYPES_TAKEN = setOf(View.AUTOFILL_TYPE_TEXT, View.AUTOFILL_TYPE_LIST)
        private val ADDRESS_PARTS = setOf(
            IdentityPart.ADDRESS_1,
            IdentityPart.ADDRESS_2,
            IdentityPart.CITY,
            IdentityPart.STATE,
            IdentityPart.POSTAL_CODE,
            IdentityPart.COUNTRY,
        )
        private val SAYS_NOTHING = setOf("off", "on", "shipping", "billing")
        private val EXCLUDED_WORDS = setOf(
            "ssn", "passport", "license", "licence", "password", "passcode",
            "username", "login", "otp", "totp", "pin", "cvv", "cvc", "csc", "card",
        )

        @Suppress("DEPRECATION")
        fun fromBundle(extras: Bundle): IdentityForm? {
            val packageName = extras.getString(PACKAGE) ?: return null
            val ids = extras.getParcelableArrayList<AutofillId>(IDS) ?: return null
            val parts = extras.getIntArray(PARTS) ?: return null
            val types = extras.getIntArray(TYPES) ?: return null
            if (parts.size != ids.size || types.size != ids.size) return null
            val fields = ids.mapIndexed { index, id ->
                IdentityField(
                    id,
                    IdentityPart.entries.getOrNull(parts[index]) ?: return null,
                    types[index],
                    extras.getStringArray("$OPTIONS$index").orEmpty().toList(),
                )
            }
            return IdentityForm(packageName, extras.getString(WEB_DOMAIN), extras.getString(WEB_SCHEME), fields)
        }

        private data class Scope(val window: Int, val origin: Form.WebOrigin?)
        private data class Matched(val field: IdentityField, val scope: Scope, val focused: Boolean)

        fun parse(structure: AssistStructure): IdentityForm? {
            val matched = mutableListOf<Matched>()
            fun visit(
                node: AssistStructure.ViewNode,
                window: Int,
                windowWidth: Int,
                inherited: Form.WebOrigin?,
                parentLeft: Float,
                parentTop: Float,
                parentAlpha: Float,
            ) {
                if (Form.isHiddenNode(node, parentAlpha)) return
                val origin = when (val step = Form.resolveOrigin(inherited, node)) {
                    is Form.OriginStep.Same -> step.origin
                    Form.OriginStep.Conflict -> return
                }
                val bounds = Form.nodeBounds(node, parentLeft, parentTop)
                val id = node.autofillId
                val part = partOf(node)
                if (id != null &&
                    part != null &&
                    Form.isVisibleBounds(bounds, windowWidth) &&
                    node.autofillType in TYPES_TAKEN
                ) {
                    matched += Matched(
                        IdentityField(id, part, node.autofillType, node.autofillOptions.orEmpty().map { it.toString() }),
                        Scope(window, origin),
                        node.isFocused,
                    )
                }
                val childLeft = bounds.left - node.scrollX
                val childTop = bounds.top - node.scrollY
                val alpha = Form.shownAlpha(parentAlpha, node.alpha)
                for (index in 0 until node.childCount) {
                    visit(node.getChildAt(index), window, windowWidth, origin, childLeft, childTop, alpha)
                }
            }
            for (index in 0 until structure.windowNodeCount) {
                val windowNode = structure.getWindowNodeAt(index)
                visit(windowNode.rootViewNode, index, windowNode.width, null, 0f, 0f, 1f)
            }
            val groups = matched.groupBy { it.scope }.values.mapNotNull { group ->
                val retained = IdentityPart.entries.mapNotNull { part ->
                    val ofPart = group.filter { it.field.part == part }
                    ofPart.firstOrNull { it.focused } ?: ofPart.firstOrNull()
                }
                val hasAddress = retained.any { it.field.part in ADDRESS_PARTS }
                retained.takeIf { it.size >= 2 || hasAddress }
            }
            val chosen = groups.firstOrNull { group -> group.any { it.focused } } ?: groups.firstOrNull() ?: return null
            val scope = chosen.first().scope
            return IdentityForm(
                structure.activityComponent.packageName,
                scope.origin?.domain,
                scope.origin?.scheme,
                chosen.map { it.field },
                chosen.any { it.focused },
            )
        }

        private fun partOf(node: AssistStructure.ViewNode): IdentityPart? {
            if (Form.isPassword(node) || Form.isOneTimeCode(node)) return null
            val hints = Form.hints(node)
            for (hint in hints) {
                when (hint) {
                    "personname", "name" -> return IdentityPart.FULL_NAME
                    "personnameprefix", "honorific-prefix" -> return IdentityPart.TITLE_PREFIX
                    "persongivenname", "given-name" -> return IdentityPart.FIRST_NAME
                    "personmiddlename", "additional-name" -> return IdentityPart.MIDDLE_NAME
                    "personfamilyname", "family-name" -> return IdentityPart.LAST_NAME
                    "organization" -> return IdentityPart.COMPANY
                    "emailaddress", "email" -> return IdentityPart.EMAIL
                    "phonenumber", "tel", "tel-national" -> return IdentityPart.PHONE
                    "postaladdress", "streetaddress", "street-address", "address-line1" -> return IdentityPart.ADDRESS_1
                    "extendedaddress", "address-line2" -> return IdentityPart.ADDRESS_2
                    "address-line3" -> return IdentityPart.ADDRESS_3
                    "addresslocality", "address-level2" -> return IdentityPart.CITY
                    "addressregion", "address-level1" -> return IdentityPart.STATE
                    "postalcode", "postal-code" -> return IdentityPart.POSTAL_CODE
                    "addresscountry", "country", "country-name" -> return IdentityPart.COUNTRY
                }
            }
            if (hints.any { it.isNotBlank() && it !in SAYS_NOTHING && !it.startsWith("section-") }) return null
            val names = Form.names(node)
            val words = names.flatMap(Form::words).toSet()
            if (words.any { it in EXCLUDED_WORDS }) return null
            val joined = names.joinToString(" ").lowercase()
            if (joined.contains("social security") || joined.contains("주민등록") || joined.contains("여권") || joined.contains("면허")) {
                return null
            }
            val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
            val inputVariation = node.inputType and InputType.TYPE_MASK_VARIATION
            if (inputClass == InputType.TYPE_CLASS_TEXT && inputVariation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS) {
                return IdentityPart.EMAIL
            }
            if (inputClass == InputType.TYPE_CLASS_PHONE) return IdentityPart.PHONE
            return when {
                joined.contains("first name") || joined.contains("given name") || "fname" in words || ("first" in words && "name" in words) -> IdentityPart.FIRST_NAME
                joined.contains("middle name") || "mname" in words || ("middle" in words && "name" in words) -> IdentityPart.MIDDLE_NAME
                joined.contains("last name") || joined.contains("family name") || "lname" in words || "surname" in words || ("last" in words && "name" in words) -> IdentityPart.LAST_NAME
                joined.contains("full name") || joined.contains("성명") || joined.contains("이름") || "fullname" in words -> IdentityPart.FULL_NAME
                "company" in words || "organization" in words || "organisation" in words || joined.contains("회사") -> IdentityPart.COMPANY
                "email" in words || joined.contains("e-mail") || joined.contains("이메일") -> IdentityPart.EMAIL
                "phone" in words || "telephone" in words || "mobile" in words || joined.contains("전화") || joined.contains("휴대폰") -> IdentityPart.PHONE
                joined.contains("address 2") || joined.contains("address line 2") || joined.contains("address2") || joined.contains("addr2") || joined.contains("상세주소") -> IdentityPart.ADDRESS_2
                joined.contains("address 3") || joined.contains("address line 3") || joined.contains("address3") || joined.contains("addr3") -> IdentityPart.ADDRESS_3
                joined.contains("street") || joined.contains("address 1") || joined.contains("address line 1") || joined.contains("address1") || joined.contains("addr1") || "address" in words || joined.contains("주소") -> IdentityPart.ADDRESS_1
                "city" in words || "locality" in words || joined.contains("도시") -> IdentityPart.CITY
                "state" in words || "province" in words || "region" in words -> IdentityPart.STATE
                "zip" in words || "zipcode" in words || "postcode" in words || joined.contains("postal") || joined.contains("우편번호") -> IdentityPart.POSTAL_CODE
                "country" in words || joined.contains("국가") -> IdentityPart.COUNTRY
                else -> null
            }
        }
    }
}
