// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.opensecretmanager.vault.ItemKind

/** The shield with a keyhole, as the app's icon draws it, in [tint]. */
@Composable
fun BrandMark(size: Dp, tint: Color = MaterialTheme.colorScheme.primary) {
    Canvas(Modifier.size(size).clearAndSetSemantics { }) {
        val w = this.size.width
        val h = this.size.height
        val shield = Path().apply {
            moveTo(w * .5f, h * .06f)
            lineTo(w * .86f, h * .2f)
            lineTo(w * .86f, h * .52f)
            cubicTo(w * .86f, h * .74f, w * .68f, h * .88f, w * .5f, h * .96f)
            cubicTo(w * .32f, h * .88f, w * .14f, h * .74f, w * .14f, h * .52f)
            lineTo(w * .14f, h * .2f)
            close()
        }
        drawPath(shield, tint, style = Stroke(width = w * .07f))
        // The keyhole: a ring over a short stem.
        drawCircle(tint, radius = w * .085f, center = Offset(w * .5f, h * .42f))
        drawRect(tint, topLeft = Offset(w * .465f, h * .45f), size = Size(w * .07f, h * .2f))
    }
}

/** Crisp drawn search glass icon (zero icon-pack dependency). */
@Composable
fun SearchGlyph(size: Dp = 18.dp, tint: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Canvas(Modifier.size(size).clearAndSetSemantics { }) {
        val stroke = this.size.minDimension * 0.11f
        val r = this.size.minDimension * 0.3f
        val center = Offset(this.size.width * 0.43f, this.size.height * 0.43f)
        drawCircle(tint, radius = r, center = center, style = Stroke(width = stroke))
        drawLine(
            color = tint,
            start = Offset(center.x + r * 0.72f, center.y + r * 0.72f),
            end = Offset(this.size.width * 0.86f, this.size.height * 0.86f),
            strokeWidth = stroke,
            cap = StrokeCap.Round,
        )
    }
}

/** An item's mark in a list: its first letter, on the colour of its kind. */
@Composable
fun ItemAvatar(title: String, kind: ItemKind, size: Dp = 44.dp) {
    val (tint, ink) = kindColors(kind)
    Box(
        Modifier.size(size).background(tint, RoundedCornerShape(size * 0.3f)),
        contentAlignment = Alignment.Center,
    ) {
        val mark = when (kind) {
            ItemKind.CARD -> "▭"
            ItemKind.SECURE_NOTE -> "≡"
            else -> title.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "•"
        }
        // Decoration: the row's text already says what the item is.
        Text(
            mark,
            color = ink,
            fontWeight = FontWeight.ExtraBold,
            fontSize = (size.value * 0.42f).sp,
            modifier = Modifier.clearAndSetSemantics { },
        )
    }
}

/** Circular attention badge matching Desktop and Browser Extension. */
@Composable
fun AttentionBadge(description: String, tag: String) {
    Box(
        modifier = Modifier
            .size(22.dp)
            .background(MaterialTheme.colorScheme.primary, CircleShape)
            .semantics { contentDescription = description }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            "!",
            color = MaterialTheme.colorScheme.onPrimary,
            fontWeight = FontWeight.ExtraBold,
            fontSize = 12.sp,
            modifier = Modifier.clearAndSetSemantics { },
        )
    }
}

/** Small live sync status indicator dot. */
@Composable
fun StatusDot(color: Color, size: Dp = 8.dp) {
    Box(
        Modifier
            .size(size)
            .background(color, CircleShape)
            .clearAndSetSemantics { },
    )
}

/** Rounded capsule pill for a tag in item detail. */
@Composable
fun TagPill(tag: String) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Text(
            "#$tag",
            style = MaterialTheme.typography.labelMedium,
            fontFamily = MaterialTheme.osm.mono,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

/** A rounded block that groups rows, as the desktop's record card does. */
@Composable
fun Card(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        content = content,
    )
}

/** A small caps heading over a group of rows. */
@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.padding(start = 4.dp, top = 8.dp, bottom = 2.dp).semantics { heading() },
    )
}

/** Rows in a [Card], with a hairline between them. */
@Composable
fun CardRows(rows: List<@Composable () -> Unit>, modifier: Modifier = Modifier) {
    if (rows.isEmpty()) return
    Card(modifier) {
        Column {
            rows.forEachIndexed { index, row ->
                if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
                row()
            }
        }
    }
}

/** A single labelled record row designed to live inside [CardRows]. */
@Composable
fun FieldRow(
    label: String,
    value: String,
    tag: String? = null,
    monospace: Boolean = false,
    action: @Composable () -> Unit = {},
) {
    Row(
        Modifier.fillMaxWidth().padding(start = 16.dp, top = 12.dp, bottom = 12.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                value,
                style = MaterialTheme.typography.bodyLarge,
                fontFamily = if (monospace) MaterialTheme.osm.mono else null,
                modifier = tag?.let { Modifier.testTag(it) } ?: Modifier,
            )
        }
        action()
    }
}

/** A line of a settings list: a title with a help text under it, and a control to the right. */
@Composable
fun SettingRow(title: String, help: String? = null, modifier: Modifier = Modifier, control: @Composable () -> Unit) {
    Row(
        modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            help?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        control()
    }
}

/** The mark of a row that opens something. */
@Composable
fun Chevron() {
    Text(
        "›",
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        fontSize = 18.sp,
        fontWeight = FontWeight.Medium,
        modifier = Modifier.clearAndSetSemantics { },
    )
}

/** Semantic allowlist of vault badge colors matching `osm_vault_core::VAULT_BADGE_COLORS`. */
val VAULT_BADGE_COLOR_KEYS: List<String> =
    listOf("cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate")

/** Dot/ink color for a semantic vault badge key, tuned for light & dark themes. */
@Composable
fun vaultBadgeDotColor(key: String): Color {
    val dark = MaterialTheme.colorScheme.background.red < 0.5f
    return when (key) {
        "amber" -> if (dark) Color(0xFFE6B46E) else Color(0xFF9C5E14)
        "emerald" -> if (dark) Color(0xFF68C995) else Color(0xFF1F7A4D)
        "rose" -> if (dark) Color(0xFFF08CA8) else Color(0xFFB52B57)
        "violet" -> if (dark) Color(0xFFB79CF2) else Color(0xFF623EB8)
        "teal" -> if (dark) Color(0xFF5DC4C2) else Color(0xFF14767A)
        "coral" -> if (dark) Color(0xFFF29674) else Color(0xFFC24A24)
        "slate" -> if (dark) Color(0xFFA7B2C2) else Color(0xFF526072)
        else -> if (dark) Color(0xFF7CB4F8) else Color(0xFF215DB8) // cobalt
    }
}

/** Small colored dot identifying a vault workspace. */
@Composable
fun VaultDot(colorKey: String, size: Dp = 9.dp) {
    Box(
        Modifier
            .size(size)
            .background(vaultBadgeDotColor(colorKey), CircleShape)
            .clearAndSetSemantics { },
    )
}

/** Compact `[Vault name]` pill badge used in unified multi-vault autofill & remote prompts. */
@Composable
fun VaultBadge(name: String, colorKey: String, modifier: Modifier = Modifier) {
    val dot = vaultBadgeDotColor(colorKey)
    Surface(
        modifier = modifier,
        shape = CircleShape,
        color = dot.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, dot.copy(alpha = 0.35f)),
    ) {
        Row(
            Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            VaultDot(colorKey, size = 7.dp)
            Text(
                name,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = dot,
            )
        }
    }
}

/** Quiet hint shown when one or more configured vaults are locked during unified autofill. */
@Composable
fun LockedVaultHint(lockedCount: Int, modifier: Modifier = Modifier) {
    if (lockedCount <= 0) return
    Text(
        if (lockedCount == 1) {
            tr("1 locked vault not searched")
        } else {
            tr("{count} locked vaults not searched", "count" to lockedCount)
        },
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.testTag("locked-vault-hint"),
    )
}
