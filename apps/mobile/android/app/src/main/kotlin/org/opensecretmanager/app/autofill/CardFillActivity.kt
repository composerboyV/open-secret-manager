// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app.autofill

import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import org.opensecretmanager.app.OsmTheme
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.dp
import org.opensecretmanager.app.AttributedItem
import org.opensecretmanager.app.BiometricUnlock
import org.opensecretmanager.app.Busy
import org.opensecretmanager.app.LockedVaultHint
import org.opensecretmanager.app.VaultBadge
import org.opensecretmanager.app.tr
import org.opensecretmanager.app.FingerprintPrompts
import org.opensecretmanager.app.Message
import org.opensecretmanager.app.ProtectedActivity
import org.opensecretmanager.app.Screen
import org.opensecretmanager.app.Unlock
import org.opensecretmanager.app.VaultApp
import org.opensecretmanager.app.VaultSession
import org.opensecretmanager.app.cardLine
import org.opensecretmanager.app.screenState
import org.opensecretmanager.vault.CardFill
import org.opensecretmanager.vault.ItemKind
import org.opensecretmanager.vault.ItemSummary

/**
 * Where the owner fills a card into a card form of another app or a page,
 * after choosing "unlock to fill a card" in it: unlock, see who asks and
 * what the form asks for, choose the card. A card belongs to no site, so
 * every card is offered, to any app or page; nothing is remembered for an
 * app, and the owner chooses each time. A card the owner chose in the
 * system's list while the vault was unlocked ([ITEM]) is filled without
 * this screen showing, or once unlocked if the vault locked meanwhile.
 * Once this screen goes, the vault locks as when the app is left.
 */
class CardFillActivity : ProtectedActivity() {
    private lateinit var form: CardForm

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        form = intent.extras?.let(CardForm::fromBundle) ?: return finish()
        val session = (application as VaultApp).session
        if (savedInstanceState == null) session.askAtOnceNext()
        val requester = Requester.of(this, form)
        val chosen = intent.getStringExtra(ITEM)
        val chosenSlot = intent.getStringExtra(SLOT_ID)
        if (chosen == null || requester == null) return show(session, requester, null, null)
        // Nothing drawn while it fills: the app that asked stays in sight.
        val background = window.decorView.background
        window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        session.fillCardChosenInSlot(chosenSlot, chosen) { card ->
            if (card != null) {
                finishWith(card)
            } else {
                window.setBackgroundDrawable(background)
                show(session, requester, chosen, chosenSlot)
            }
        }
    }

    private fun show(session: VaultSession, requester: Requester?, chosen: String?, chosenSlot: String?) {
        val prompts = FingerprintPrompts(this, { session.biometricForActive() }, session, requester?.said)
        setContent {
            OsmTheme {
                CardFillScreen(form, requester, chosen, chosenSlot, session, prompts, onFill = ::finishWith, onCancel = ::finish)
            }
        }
    }

    /** Hands the card to the form that asked, which fills it at once. */
    private fun finishWith(card: CardFill) {
        val values = form.values(card)
        if (values.isEmpty()) return finish()
        val presentation = entry(this, getString(org.opensecretmanager.app.R.string.app_name))
        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation).apply {
            values.forEach { (id, value) -> setValue(id, value) }
        }.build()
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
        finish()
    }

    companion object {
        /** The extra naming the card the owner chose in the system's list. */
        const val ITEM = "item"
        const val SLOT_ID = "slot_id"
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
@Composable
private fun CardFillScreen(
    form: CardForm,
    requester: Requester?,
    chosen: String?,
    chosenSlot: String?,
    session: VaultSession,
    prompts: FingerprintPrompts,
    onFill: (CardFill) -> Unit,
    onCancel: () -> Unit,
) {
    val state by session.screenState()
    val context = LocalContext.current
    val biometric = remember(state.activeSlotId) { BiometricUnlock(context, state.activeSlotId) }
    val multiVault = state.slots.size > 1
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(state.notice) {
        state.notice?.let {
            snackbar.showSnackbar(it)
            session.dismissNotice()
        }
    }
    var pending by remember { mutableStateOf(chosen) }
    LaunchedEffect(state.screen, pending, state.unlockedSlotCount) {
        val item = pending ?: return@LaunchedEffect
        if (state.unlockedSlotCount <= 0 || requester == null) return@LaunchedEffect
        pending = null
        session.fillCardInSlot(chosenSlot, item, onFill)
    }
    var cardsPair by remember { mutableStateOf<Pair<List<AttributedItem>, Int>?>(null) }
    LaunchedEffect(state.unlockedSlotCount, state.items) {
        if (state.unlockedSlotCount > 0) session.cardsToChooseAll { cardsPair = it }
    }
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = { Text(tr("Fill a card")) },
                actions = { TextButton(onClick = onCancel, modifier = Modifier.testTag("cancel")) { Text(tr("Cancel")) } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when {
                requester == null -> Message(
                    tr("Nothing to fill"),
                    tr("Open Secret Manager cannot tell which app asks, so it fills nothing."),
                )
                state.screen == Screen.OPENING -> Message(tr("Opening…"))
                state.unlockedSlotCount > 0 && state.screen == Screen.UNLOCKED -> Column {
                    Asker(requester)
                    if (multiVault) AutofillSlotStrip(state.slots) { session.selectSlot(it) }
                    Asks(form)
                    val pair = cardsPair
                    if (pair != null) {
                        CardRows(pair.first, multiVault, pair.second) { entry ->
                            session.fillCardInSlot(entry.slotId, entry.item.id, onFill)
                        }
                    }
                }
                state.screen == Screen.LOCKED -> Column {
                    Asker(requester)
                    if (multiVault) AutofillSlotStrip(state.slots) { session.selectSlot(it) }
                    Unlock(state, session, biometric, prompts::unlock, prompts::keep)
                }
                state.screen == Screen.REMOVED -> Message(tr("This phone was removed from the vault"))
                state.screen == Screen.UNREADABLE -> Message(tr("The vault on this phone cannot be opened"), state.unreadable)
                else -> Message(tr("This phone has no vault yet"), tr("Join your vault in Open Secret Manager first."))
            }
            state.busy?.let { Busy(it) }
        }
    }
}

/** What of a card the form takes, which goes to whoever [Asker] names. */
@Composable
private fun Asks(form: CardForm) {
    Text(
        tr(
            "This form asks for the card's {fields}. A card is offered to any app or page that asks: choose one only if this is where you mean to pay.",
            "fields" to form.asks.joinToString(", ") { it.said },
        ),
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp).testTag("card-asks"),
    )
}

@Composable
private fun CardRows(
    cards: List<AttributedItem>,
    showVaultBadge: Boolean,
    lockedVaultCount: Int,
    onChoose: (AttributedItem) -> Unit,
) {
    if (cards.isEmpty()) {
        Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(tr("No card saved"), style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag("no-cards"))
            Text(tr("Add a card in Open Secret Manager, or on your computer."), style = MaterialTheme.typography.bodyMedium)
            LockedVaultHint(lockedVaultCount)
        }
        return
    }
    Column {
        LazyColumn(Modifier.weight(1f, fill = false).padding(horizontal = 24.dp)) {
            items(cards, key = { "${it.slotId}:${it.item.id}" }) { entry ->
                Column(Modifier.fillMaxWidth().clickable { onChoose(entry) }.padding(vertical = 12.dp).testTag("fill:${entry.item.title}")) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(entry.item.title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f, fill = false))
                        if (showVaultBadge) VaultBadge(entry.vaultName, entry.badgeColor)
                    }
                    Text(cardLine(entry.item.brand, entry.item.cardEnding), style = MaterialTheme.typography.bodySmall)
                }
                HorizontalDivider()
            }
        }
        if (lockedVaultCount > 0) {
            LockedVaultHint(lockedVaultCount, Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
        }
    }
}
