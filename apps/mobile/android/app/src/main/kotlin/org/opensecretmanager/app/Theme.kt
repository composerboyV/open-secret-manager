// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.content.Context
import android.graphics.Color as AndroidColor
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.opensecretmanager.vault.ItemKind

// Unified Open Secret Manager warm theme across Desktop, Browser Extension,
// Android, and iOS: Warm Paper (#FAF7F0) in light mode and Warm Obsidian
// (#11100E) in dark mode, with Amber (#DDA45B / #7A4E1A) accents tuned for
// WCAG 2.1 AA contrast. System fonts only: nothing is downloaded or bundled.

/** User-chosen theme mode stored locally on this phone. */
enum class AppThemeMode(val code: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark"),
    ;

    companion object {
        fun fromCode(code: String?): AppThemeMode = entries.firstOrNull { it.code == code } ?: SYSTEM
    }
}

/** Reactive theme preference shared by every Activity in the app. */
object AppTheme {
    private const val PREFERENCES = "settings"
    private const val KEY = "app-theme"

    var preference by mutableStateOf(AppThemeMode.SYSTEM)
        private set

    fun load(context: Context) {
        val stored = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).getString(KEY, null)
        preference = AppThemeMode.fromCode(stored)
    }

    fun set(context: Context, mode: AppThemeMode) {
        preference = mode
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit().apply {
            if (mode == AppThemeMode.SYSTEM) remove(KEY) else putString(KEY, mode.code)
        }.apply()
    }

    fun isDark(systemDark: Boolean): Boolean = when (preference) {
        AppThemeMode.SYSTEM -> systemDark
        AppThemeMode.LIGHT -> false
        AppThemeMode.DARK -> true
    }
}

private val Amber = Color(0xFFDDA45B)
private val AmberDeep = Color(0xFF7A4E1A)

private val Dark = darkColorScheme(
    primary = Amber,
    onPrimary = Color(0xFF17130E),
    primaryContainer = Color(0xFF33281C),
    onPrimaryContainer = Color(0xFFF2C683),
    secondary = Color(0xFFB8AD9C),
    onSecondary = Color(0xFF17130E),
    secondaryContainer = Color(0xFF2A261F),
    onSecondaryContainer = Color(0xFFE6DDCE),
    tertiary = Color(0xFFE5AD63),
    onTertiary = Color(0xFF17130E),
    tertiaryContainer = Color(0xFF281F14),
    onTertiaryContainer = Color(0xFFF2C683),
    background = Color(0xFF11100E),
    onBackground = Color(0xFFF4F0E7),
    surface = Color(0xFF11100E),
    onSurface = Color(0xFFF4F0E7),
    surfaceVariant = Color(0xFF1D1B18),
    onSurfaceVariant = Color(0xFFB4ACA1),
    surfaceContainerLowest = Color(0xFF0D0C0A),
    surfaceContainerLow = Color(0xFF161512),
    surfaceContainer = Color(0xFF1C1A16),
    surfaceContainerHigh = Color(0xFF24211C),
    surfaceContainerHighest = Color(0xFF2B2721),
    outline = Color(0xFF6F685D),
    outlineVariant = Color(0xFF312D26),
    inverseSurface = Color(0xFFEDE5D6),
    inverseOnSurface = Color(0xFF191612),
    inversePrimary = AmberDeep,
    error = Color(0xFFF4B7A2),
    onError = Color(0xFF26140F),
    errorContainer = Color(0xFF2D1E1A),
    onErrorContainer = Color(0xFFF4B7A2),
)

private val Light = lightColorScheme(
    primary = AmberDeep,
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFF5E2C1),
    onPrimaryContainer = Color(0xFF5E380E),
    secondary = Color(0xFF544D42),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFEFE8D8),
    onSecondaryContainer = Color(0xFF2B2418),
    tertiary = Color(0xFF7A4B15),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFF6E7CE),
    onTertiaryContainer = Color(0xFF663D0F),
    background = Color(0xFFFAF7F0),
    onBackground = Color(0xFF191612),
    surface = Color(0xFFFAF7F0),
    onSurface = Color(0xFF191612),
    surfaceVariant = Color(0xFFEFE8D8),
    onSurfaceVariant = Color(0xFF544D42),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF6F1E6),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFEFE8D8),
    surfaceContainerHighest = Color(0xFFE5DDCB),
    outline = Color(0xFF8C8478),
    outlineVariant = Color(0xFFDBD1BE),
    inverseSurface = Color(0xFF241E17),
    inverseOnSurface = Color(0xFFFAF5EC),
    inversePrimary = Amber,
    error = Color(0xFF8C2314),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFAE5E0),
    onErrorContainer = Color(0xFF8C2314),
)

private val Type = Typography().let { base ->
    fun TextStyle.tight(weight: FontWeight, spacing: Double = 0.0) = copy(fontWeight = weight, letterSpacing = spacing.sp)
    Typography(
        displaySmall = base.displaySmall.tight(FontWeight.Bold, -0.5),
        headlineMedium = base.headlineMedium.tight(FontWeight.Bold, -0.4),
        headlineSmall = base.headlineSmall.tight(FontWeight.Bold, -0.3),
        titleLarge = base.titleLarge.tight(FontWeight.Bold, -0.2),
        titleMedium = base.titleMedium.tight(FontWeight.SemiBold),
        titleSmall = base.titleSmall.tight(FontWeight.SemiBold),
        bodyLarge = base.bodyLarge,
        bodyMedium = base.bodyMedium,
        bodySmall = base.bodySmall,
        labelLarge = base.labelLarge.tight(FontWeight.SemiBold),
        labelMedium = base.labelMedium.tight(FontWeight.SemiBold, 0.4),
        labelSmall = base.labelSmall.tight(FontWeight.SemiBold, 0.8),
    )
}

private val Round = Shapes(
    extraSmall = RoundedCornerShape(12.dp), // text fields
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

/** What the theme adds to Material's own: item-kind palettes, warm status accents, and mono face. */
@Immutable
class OsmExtras(
    val login: Color,
    val loginTint: Color,
    val note: Color,
    val noteTint: Color,
    val card: Color,
    val cardTint: Color,
    val identity: Color,
    val identityTint: Color,
    val good: Color,
    val warnBorder: Color,
    val errorBorder: Color,
    val mono: FontFamily = FontFamily.Monospace,
)

private val DarkExtras = OsmExtras(
    login = Color(0xFFE6B46E), loginTint = Color(0xFF342A1E),
    note = Color(0xFF9CC2B6), noteTint = Color(0xFF222C29),
    card = Color(0xFF9CC5E3), cardTint = Color(0xFF1D2B36),
    identity = Color(0xFFC1B3DE), identityTint = Color(0xFF29233B),
    good = Color(0xFF86B768),
    warnBorder = Color(0xFF694B2D),
    errorBorder = Color(0xFF6C3D32),
)

private val LightExtras = OsmExtras(
    login = Color(0xFF6B4111), loginTint = Color(0xFFF5E2C1),
    note = Color(0xFF224F42), noteTint = Color(0xFFDCEBE4),
    card = Color(0xFF1D496B), cardTint = Color(0xFFDBEAF5),
    identity = Color(0xFF4B3878), identityTint = Color(0xFFE7DFF5),
    good = Color(0xFF267847),
    warnBorder = Color(0xFFD4B07C),
    errorBorder = Color(0xFFDFA497),
)

val LocalOsm = staticCompositionLocalOf { DarkExtras }

val MaterialTheme.osm: OsmExtras
    @Composable get() = LocalOsm.current

/** The tint behind an item's icon and the colour of the icon, by kind. */
@Composable
fun kindColors(kind: ItemKind): Pair<Color, Color> {
    val osm = MaterialTheme.osm
    return when (kind) {
        ItemKind.LOGIN -> osm.loginTint to osm.login
        ItemKind.SECURE_NOTE -> osm.noteTint to osm.note
        ItemKind.CARD -> osm.cardTint to osm.card
        ItemKind.IDENTITY -> osm.identityTint to osm.identity
    }
}

@Composable
fun OsmTheme(dark: Boolean = AppTheme.isDark(isSystemInDarkTheme()), content: @Composable () -> Unit) {
    val context = LocalContext.current
    LaunchedEffect(dark) {
        val activity = context as? ComponentActivity ?: return@LaunchedEffect
        val style = if (dark) {
            SystemBarStyle.dark(AndroidColor.TRANSPARENT)
        } else {
            SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
        }
        activity.enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
    }
    val scheme: ColorScheme = if (dark) Dark else Light
    androidx.compose.runtime.CompositionLocalProvider(LocalOsm provides if (dark) DarkExtras else LightExtras) {
        MaterialTheme(colorScheme = scheme, typography = Type, shapes = Round, content = content)
    }
}
