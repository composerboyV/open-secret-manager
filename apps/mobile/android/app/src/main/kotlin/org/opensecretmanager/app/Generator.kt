// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import kotlin.math.roundToInt
import org.opensecretmanager.vault.PassphraseOptions
import org.opensecretmanager.vault.PasswordOptions
import org.opensecretmanager.vault.defaultPassphraseOptions
import org.opensecretmanager.vault.defaultPasswordOptions
import org.opensecretmanager.vault.generatePassphrase
import org.opensecretmanager.vault.generatePassword

/**
 * What the password generator makes on this phone, kept with its other
 * settings: the shared code's choice until the owner changes it, which the
 * editor's Generate, and a password made at a sign-up, use.
 */
object Generator {
    private const val PREFERENCES = "settings"
    private const val LENGTH = "generator-length"
    private const val LOWERCASE = "generator-lowercase"
    private const val UPPERCASE = "generator-uppercase"
    private const val DIGITS = "generator-digits"
    private const val SYMBOLS = "generator-symbols"
    private const val AVOID_LOOK_ALIKE = "generator-avoid-look-alike"
    private const val PASSPHRASE = "generator-passphrase"
    private const val WORDS = "generator-words"
    private const val SEPARATOR = "generator-separator"
    private const val CAPITALIZE = "generator-capitalize"
    private const val INCLUDE_NUMBER = "generator-include-number"

    /** The lengths offered. */
    val LENGTHS = 8..64

    /** The word counts offered for passphrase mode. */
    val WORDS_RANGE = 3..12

    /** Allowed passphrase separators. */
    val SEPARATORS = listOf("-" to "Hyphen", "." to "Period", "_" to "Underscore", " " to "Space", "" to "None")

    /** The owner's choice, or the shared code's if none is kept, or one kept is not one it can be. */
    fun options(context: Context): PasswordOptions {
        val defaults = defaultPasswordOptions()
        val kept = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        val options = PasswordOptions(
            length = kept.getInt(LENGTH, defaults.length.toInt()).coerceAtLeast(0).toUInt(),
            lowercase = kept.getBoolean(LOWERCASE, defaults.lowercase),
            uppercase = kept.getBoolean(UPPERCASE, defaults.uppercase),
            digits = kept.getBoolean(DIGITS, defaults.digits),
            symbols = kept.getBoolean(SYMBOLS, defaults.symbols),
            avoidLookAlike = kept.getBoolean(AVOID_LOOK_ALIKE, defaults.avoidLookAlike),
        )
        return options.takeIf(::allowed) ?: defaults
    }

    fun set(context: Context, options: PasswordOptions) {
        require(allowed(options))
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit()
            .putInt(LENGTH, options.length.toInt())
            .putBoolean(LOWERCASE, options.lowercase)
            .putBoolean(UPPERCASE, options.uppercase)
            .putBoolean(DIGITS, options.digits)
            .putBoolean(SYMBOLS, options.symbols)
            .putBoolean(AVOID_LOOK_ALIKE, options.avoidLookAlike)
            .apply()
    }

    fun isPassphrase(context: Context): Boolean =
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).getBoolean(PASSPHRASE, false)

    fun setPassphraseMode(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit()
            .putBoolean(PASSPHRASE, enabled)
            .apply()
    }

    fun passphraseOptions(context: Context): PassphraseOptions {
        val defaults = defaultPassphraseOptions()
        val kept = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        val options = PassphraseOptions(
            words = kept.getInt(WORDS, defaults.words.toInt()).coerceAtLeast(0).toUInt(),
            separator = kept.getString(SEPARATOR, defaults.separator) ?: defaults.separator,
            capitalize = kept.getBoolean(CAPITALIZE, defaults.capitalize),
            includeNumber = kept.getBoolean(INCLUDE_NUMBER, defaults.includeNumber),
        )
        return options.takeIf(::allowedPassphrase) ?: defaults
    }

    fun setPassphraseOptions(context: Context, options: PassphraseOptions) {
        require(allowedPassphrase(options))
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit()
            .putInt(WORDS, options.words.toInt())
            .putString(SEPARATOR, options.separator)
            .putBoolean(CAPITALIZE, options.capitalize)
            .putBoolean(INCLUDE_NUMBER, options.includeNumber)
            .apply()
    }

    /** Generates a password or passphrase according to the owner's saved mode and options. */
    fun generate(context: Context): String =
        if (isPassphrase(context)) generatePassphrase(passphraseOptions(context))
        else generatePassword(options(context))

    /** Back to the shared code's choice: for tests. */
    internal fun forget(context: Context) {
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit()
            .remove(LENGTH).remove(LOWERCASE).remove(UPPERCASE).remove(DIGITS).remove(SYMBOLS).remove(AVOID_LOOK_ALIKE)
            .remove(PASSPHRASE).remove(WORDS).remove(SEPARATOR).remove(CAPITALIZE).remove(INCLUDE_NUMBER)
            .commit()
    }

    private fun allowed(options: PasswordOptions) =
        options.length.toInt() in LENGTHS && (options.lowercase || options.uppercase || options.digits || options.symbols)

    private fun allowedPassphrase(options: PassphraseOptions) =
        options.words.toInt() in WORDS_RANGE && SEPARATORS.any { it.first == options.separator }
}

/**
 * The generator's choice, to change: either random characters (length, kinds,
 * look-alikes) or a multi-word passphrase (words, separator, capitalize,
 * number). Each change persists through [Generator] and notifies [onChange].
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun GeneratorOptions(options: PasswordOptions, onChange: (PasswordOptions) -> Unit) {
    val context = LocalContext.current
    var passphraseMode by remember { mutableStateOf(Generator.isPassphrase(context)) }
    var phrase by remember { mutableStateOf(Generator.passphraseOptions(context)) }
    var length by remember(options.length) { mutableFloatStateOf(options.length.toFloat()) }
    var words by remember(phrase.words) { mutableFloatStateOf(phrase.words.toFloat()) }
    val kinds = listOf(
        Triple("A–Z", options.uppercase) { on: Boolean -> options.copy(uppercase = on) },
        Triple("a–z", options.lowercase) { on: Boolean -> options.copy(lowercase = on) },
        Triple("0–9", options.digits) { on: Boolean -> options.copy(digits = on) },
        Triple("!@#$", options.symbols) { on: Boolean -> options.copy(symbols = on) },
    )
    val chosen = kinds.count { it.second }
    Column(Modifier.fillMaxWidth().testTag("generator-options"), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = !passphraseMode,
                onClick = {
                    passphraseMode = false
                    Generator.setPassphraseMode(context, false)
                    onChange(options)
                },
                label = { Text(tr("Password")) },
                modifier = Modifier.testTag("generator-mode:password"),
            )
            FilterChip(
                selected = passphraseMode,
                onClick = {
                    passphraseMode = true
                    Generator.setPassphraseMode(context, true)
                    onChange(options)
                },
                label = { Text(tr("Passphrase")) },
                modifier = Modifier.testTag("generator-mode:passphrase"),
            )
        }
        if (passphraseMode) {
            Text(tr("Words {count}", "count" to words.roundToInt()), style = MaterialTheme.typography.labelLarge, modifier = Modifier.testTag("generator-words-shown"))
            Slider(
                value = words,
                onValueChange = { words = it },
                onValueChangeFinished = {
                    val updated = phrase.copy(words = words.roundToInt().toUInt())
                    Generator.setPassphraseOptions(context, updated)
                    phrase = updated
                    onChange(options)
                },
                valueRange = Generator.WORDS_RANGE.first.toFloat()..Generator.WORDS_RANGE.last.toFloat(),
                steps = Generator.WORDS_RANGE.last - Generator.WORDS_RANGE.first - 1,
                modifier = Modifier.testTag("generator-words"),
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Generator.SEPARATORS.forEach { (sep, label) ->
                    FilterChip(
                        selected = phrase.separator == sep,
                        onClick = {
                            val updated = phrase.copy(separator = sep)
                            Generator.setPassphraseOptions(context, updated)
                            phrase = updated
                            onChange(options)
                        },
                        label = { Text(tr(label)) },
                        modifier = Modifier.testTag("generator-sep:$label"),
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = phrase.capitalize,
                    onCheckedChange = {
                        val updated = phrase.copy(capitalize = it)
                        Generator.setPassphraseOptions(context, updated)
                        phrase = updated
                        onChange(options)
                    },
                    modifier = Modifier.testTag("generator-capitalize"),
                )
                Text(tr("Capitalize"))
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = phrase.includeNumber,
                    onCheckedChange = {
                        val updated = phrase.copy(includeNumber = it)
                        Generator.setPassphraseOptions(context, updated)
                        phrase = updated
                        onChange(options)
                    },
                    modifier = Modifier.testTag("generator-include-number"),
                )
                Text(tr("Include a number"))
            }
        } else {
            Text(tr("Length {length}", "length" to length.roundToInt()), style = MaterialTheme.typography.labelLarge, modifier = Modifier.testTag("generator-length-shown"))
            Slider(
                value = length,
                onValueChange = { length = it },
                onValueChangeFinished = { onChange(options.copy(length = length.roundToInt().toUInt())) },
                valueRange = Generator.LENGTHS.first.toFloat()..Generator.LENGTHS.last.toFloat(),
                steps = Generator.LENGTHS.last - Generator.LENGTHS.first - 1,
                modifier = Modifier.testTag("generator-length"),
            )
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                kinds.forEach { (label, on, with) ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = on,
                            onCheckedChange = { onChange(with(it)) },
                            enabled = !(on && chosen == 1),
                            modifier = Modifier.testTag("generator-kind:$label"),
                        )
                        Text(label)
                    }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = options.avoidLookAlike,
                    onCheckedChange = { onChange(options.copy(avoidLookAlike = it)) },
                    modifier = Modifier.testTag("generator-avoid-look-alike"),
                )
                Text(tr("Avoid look-alikes: l I 1 O 0"))
            }
        }
    }
}
