// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Shared Compose dimensions. Dp and text units stay distinct at call sites. */
internal object AppLayout {
    const val ICON_VIEWPORT = 24f
    const val PANEL_ALPHA = 0.35f
    const val STATUS_ALPHA = 0.12f
    private const val OFFER_CODE_SP = 36
    val offerCodeSize = OFFER_CODE_SP.sp

    private const val TOOLBAR_ELEVATION_DP = 3
    val toolbarElevation = TOOLBAR_ELEVATION_DP.dp

    private const val COMPACT_GAP_DP = 4
    val compactGap = COMPACT_GAP_DP.dp

    private const val LABEL_GAP_DP = 6
    val labelGap = LABEL_GAP_DP.dp

    private const val ITEM_GAP_DP = 8
    val itemGap = ITEM_GAP_DP.dp

    private const val SMALL_RADIUS_DP = 8
    val smallRadius = SMALL_RADIUS_DP.dp

    private const val FIELD_RADIUS_DP = 10
    val fieldRadius = FIELD_RADIUS_DP.dp

    private const val FIELD_GAP_DP = 10
    val fieldGap = FIELD_GAP_DP.dp

    private const val ROW_GAP_DP = 12
    val rowGap = ROW_GAP_DP.dp

    private const val PANEL_RADIUS_DP = 12
    val panelRadius = PANEL_RADIUS_DP.dp

    private const val INDICATOR_SIZE_DP = 12
    val indicatorSize = INDICATOR_SIZE_DP.dp

    private const val SECURITY_ICON_SIZE_DP = 14
    val securityIconSize = SECURITY_ICON_SIZE_DP.dp

    private const val ROW_PADDING_DP = 14
    val rowPadding = ROW_PADDING_DP.dp

    private const val CONTENT_PADDING_DP = 16
    val contentPadding = CONTENT_PADDING_DP.dp

    private const val CARD_RADIUS_DP = 16
    val cardRadius = CARD_RADIUS_DP.dp

    private const val SMALL_ICON_SIZE_DP = 18
    val smallIconSize = SMALL_ICON_SIZE_DP.dp

    private const val SECTION_PADDING_DP = 20
    val sectionPadding = SECTION_PADDING_DP.dp

    private const val ACTION_ICON_DP = 20
    val actionIconSize = ACTION_ICON_DP.dp

    private const val PROGRESS_SIZE_DP = 20
    val progressSize = PROGRESS_SIZE_DP.dp

    private const val LARGE_RADIUS_DP = 22
    val largeRadius = LARGE_RADIUS_DP.dp

    private const val LARGE_PADDING_DP = 24
    val largePadding = LARGE_PADDING_DP.dp

    private const val ICON_SIZE_DP = 24
    val iconSize = ICON_SIZE_DP.dp

    private const val OFFER_PADDING_DP = 32
    val offerPadding = OFFER_PADDING_DP.dp

    private const val ADDRESS_BAR_HEIGHT_DP = 44
    val addressBarHeight = ADDRESS_BAR_HEIGHT_DP.dp

    private const val ACTION_SIZE_DP = 44
    val actionSize = ACTION_SIZE_DP.dp

    private const val LARGE_ICON_SIZE_DP = 48
    val largeIconSize = LARGE_ICON_SIZE_DP.dp

    private const val GROUP_DIVIDER_INSET_DP = 52
    val groupDividerInset = GROUP_DIVIDER_INSET_DP.dp

    private const val STATUS_MINIMUM_WIDTH_DP = 60
    val statusMinimumWidth = STATUS_MINIMUM_WIDTH_DP.dp

    private const val SIGNATURE_HEIGHT_DP = 68
    val signatureHeight = SIGNATURE_HEIGHT_DP.dp

    private const val PORTRAIT_WIDTH_DP = 156
    val portraitWidth = PORTRAIT_WIDTH_DP.dp

    private const val PORTRAIT_HEIGHT_DP = 192
    val portraitHeight = PORTRAIT_HEIGHT_DP.dp

    private const val SIGNATURE_WIDTH_DP = 192
    val signatureWidth = SIGNATURE_WIDTH_DP.dp

    private const val REQUEST_MAXIMUM_HEIGHT_DP = 200
    val requestMaximumHeight = REQUEST_MAXIMUM_HEIGHT_DP.dp

    private const val DIAGNOSTICS_MAXIMUM_HEIGHT_DP = 320
    val diagnosticsMaximumHeight = DIAGNOSTICS_MAXIMUM_HEIGHT_DP.dp

    private const val DIAGNOSTICS_MAXIMUM_WIDTH_DP = 360
    val diagnosticsMaximumWidth = DIAGNOSTICS_MAXIMUM_WIDTH_DP.dp
}
