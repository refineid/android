// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.graphics.Color

private const val REFINED_ID_PRIMARY_ARGB = 0xFF0056A6
private const val REFINED_ID_PRIMARY_CONTAINER_ARGB = 0xFFD7E9FF
private const val REFINED_ID_ON_PRIMARY_CONTAINER_ARGB = 0xFF001C38
private const val REFINED_ID_SECONDARY_ARGB = 0xFF35618E
private const val REFINED_ID_BACKGROUND_ARGB = 0xFFF7F9FC
private const val REFINED_ID_ON_BACKGROUND_ARGB = 0xFF171C22
private const val REFINED_ID_SURFACE_VARIANT_ARGB = 0xFFE2E8F0
private const val REFINED_ID_ON_SURFACE_VARIANT_ARGB = 0xFF424A54
private const val REFINED_ID_ERROR_ARGB = 0xFFBA1A1A

private val RefineIdColors =
    lightColorScheme(
        primary = Color(REFINED_ID_PRIMARY_ARGB),
        onPrimary = Color.White,
        primaryContainer = Color(REFINED_ID_PRIMARY_CONTAINER_ARGB),
        onPrimaryContainer = Color(REFINED_ID_ON_PRIMARY_CONTAINER_ARGB),
        secondary = Color(REFINED_ID_SECONDARY_ARGB),
        onSecondary = Color.White,
        background = Color(REFINED_ID_BACKGROUND_ARGB),
        onBackground = Color(REFINED_ID_ON_BACKGROUND_ARGB),
        surface = Color.White,
        onSurface = Color(REFINED_ID_ON_BACKGROUND_ARGB),
        surfaceVariant = Color(REFINED_ID_SURFACE_VARIANT_ARGB),
        onSurfaceVariant = Color(REFINED_ID_ON_SURFACE_VARIANT_ARGB),
        error = Color(REFINED_ID_ERROR_ARGB),
    )

/**
 * Dark theme is the Android-provided Material baseline, not a second
 * hand-rolled brand palette: it tracks the platform in both themes.
 */
private val RefineIdDarkColors = darkColorScheme()

/** Effective dark flag for status colors, following the system theme. */
internal val LocalRefineIdDarkTheme = compositionLocalOf { false }

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun RefineIdTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    CompositionLocalProvider(LocalRefineIdDarkTheme provides darkTheme) {
        MaterialTheme(
            colorScheme = if (darkTheme) RefineIdDarkColors else RefineIdColors,
            typography = Typography(),
            content = content,
        )
    }
}

private const val SUCCESS_GREEN_DARK_ARGB = 0xFF75D69B
private const val SUCCESS_GREEN_LIGHT_ARGB = 0xFF168447
private const val WARNING_AMBER_DARK_ARGB = 0xFFFFB74D
private const val WARNING_AMBER_LIGHT_ARGB = 0xFFE18400

/** Status green that stays readable on both light and dark surfaces. */
@Composable
internal fun successStatusColor(): Color =
    if (LocalRefineIdDarkTheme.current) Color(SUCCESS_GREEN_DARK_ARGB) else Color(SUCCESS_GREEN_LIGHT_ARGB)

/** Warning amber that stays readable on both light and dark surfaces. */
@Composable
internal fun permissionStatusColor(): Color =
    if (LocalRefineIdDarkTheme.current) Color(WARNING_AMBER_DARK_ARGB) else Color(WARNING_AMBER_LIGHT_ARGB)

private const val SUCCESS_CONTAINER_LIGHT_ARGB = 0xFFD4F2DF
private const val ON_SUCCESS_CONTAINER_LIGHT_ARGB = 0xFF00391B
private const val SUCCESS_CONTAINER_DARK_ARGB = 0xFF1D4A30
private const val ON_SUCCESS_CONTAINER_DARK_ARGB = 0xFFB7F0C8
private const val WARNING_CONTAINER_LIGHT_ARGB = 0xFFFFE8C2
private const val ON_WARNING_CONTAINER_LIGHT_ARGB = 0xFF3A2400
private const val WARNING_CONTAINER_DARK_ARGB = 0xFF5A3E00
private const val ON_WARNING_CONTAINER_DARK_ARGB = 0xFFFFDDB0

/** Container and content colors of a status banner. */
internal data class StatusContainerColors(
    val container: Color,
    val content: Color,
)

/** Green banner colors for a completed action, readable in both themes. */
@Composable
internal fun successContainerColors(): StatusContainerColors =
    if (LocalRefineIdDarkTheme.current) {
        StatusContainerColors(Color(SUCCESS_CONTAINER_DARK_ARGB), Color(ON_SUCCESS_CONTAINER_DARK_ARGB))
    } else {
        StatusContainerColors(Color(SUCCESS_CONTAINER_LIGHT_ARGB), Color(ON_SUCCESS_CONTAINER_LIGHT_ARGB))
    }

/** Amber banner colors for a caution, readable in both themes. */
@Composable
internal fun warningContainerColors(): StatusContainerColors =
    if (LocalRefineIdDarkTheme.current) {
        StatusContainerColors(Color(WARNING_CONTAINER_DARK_ARGB), Color(ON_WARNING_CONTAINER_DARK_ARGB))
    } else {
        StatusContainerColors(Color(WARNING_CONTAINER_LIGHT_ARGB), Color(ON_WARNING_CONTAINER_LIGHT_ARGB))
    }
