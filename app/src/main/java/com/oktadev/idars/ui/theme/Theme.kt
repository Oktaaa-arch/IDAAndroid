package com.oktadev.idars.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.oktadev.idars.engine.IdaThemePreset

// Legacy constants kept for other screens
val IdaDarkBg = Color(0xFF2D2D2D)
val IdaDarkMnemonic = Color(0xFF7171FF)
val IdaDarkRegister = Color(0xFFF6C177)
val IdaDarkImm = Color(0xFFE47251)
val IdaDarkComment = Color(0xFF5AC35A)
val IdaDarkBranchTrue = Color(0xFF4ADE80)
val IdaDarkBranchFalse = Color(0xFFFF4545)
val IdaDarkBranchUncond = Color(0xFF60A5FA)
val IdaDarkCall = Color(0xFFC728C7)
val IdaDarkPatched = Color(0xFFFBBF24)
val IdaDarkText = Color(0xFFDDDDDD)

data class IdaSyntaxColors(
    val isDark: Boolean,
    val bg: Color,
    val surface: Color,
    val panel: Color,
    val border: Color,
    val prefix: Color,
    val spDelta: Color,
    val bytes: Color,
    val mnemonic: Color,
    val callMnem: Color,
    val branchMnem: Color,
    val retMnem: Color,
    val dataMnem: Color,
    val register: Color,
    val immediate: Color,
    val symbol: Color,
    val text: Color,
    val comment: Color,
    val autoComment: Color,
    val xref: Color,
    val exportBanner: Color,
    val highlightBg: Color,
    val selectBg: Color,
    val flowArrow: Color
)

// Calibrated from IDA Pro's dark/theme.css (#2d2d2d / #363636 / #5AC35A / #E47251 / #7171FF)
private val IdaDarkSyntax = IdaSyntaxColors(
    isDark = true,
    bg = Color(0xFF2D2D2D),
    surface = Color(0xFF363636),
    panel = Color(0xFF3E3E3E),
    border = Color(0xFF4C4C4C),
    prefix = Color(0xFF8C8C8C),
    spDelta = Color(0xFF5AC3C3),
    bytes = Color(0xFF7FA682),
    mnemonic = Color(0xFF71B7FF),
    callMnem = Color(0xFFD57BFF),
    branchMnem = Color(0xFF5AC35A),
    retMnem = Color(0xFFFF5E5E),
    dataMnem = Color(0xFFE4B051),
    register = Color(0xFFFFC66D),
    immediate = Color(0xFFE47251),
    symbol = Color(0xFF4EC9B0),
    text = Color(0xFFDDDDDD),
    comment = Color(0xFF5AC35A),
    autoComment = Color(0xFF7D9E7D),
    xref = Color(0xFF88A4FF),
    exportBanner = Color(0xFFFFC66D),
    highlightBg = Color(0xFF6B5318),
    selectBg = Color(0xFF304659),
    flowArrow = Color(0xFF4FC3F7)
)

private val DarculaSyntax = IdaSyntaxColors(
    isDark = true,
    bg = Color(0xFF2B2B2B),
    surface = Color(0xFF3C3F41),
    panel = Color(0xFF45494A),
    border = Color(0xFF555555),
    prefix = Color(0xFF808080),
    spDelta = Color(0xFF6897BB),
    bytes = Color(0xFF6A8759),
    mnemonic = Color(0xFFCC7832),
    callMnem = Color(0xFFFFC66D),
    branchMnem = Color(0xFF6A8759),
    retMnem = Color(0xFFBC3F3C),
    dataMnem = Color(0xFF9876AA),
    register = Color(0xFFA9B7C6),
    immediate = Color(0xFF6897BB),
    symbol = Color(0xFF9876AA),
    text = Color(0xFFA9B7C6),
    comment = Color(0xFF808080),
    autoComment = Color(0xFF629755),
    xref = Color(0xFF589DF6),
    exportBanner = Color(0xFFFFC66D),
    highlightBg = Color(0xFF524B18),
    selectBg = Color(0xFF214283),
    flowArrow = Color(0xFF589DF6)
)

private val DarkProSyntax = IdaSyntaxColors(
    isDark = true,
    bg = Color(0xFF1A1C23),
    surface = Color(0xFF232631),
    panel = Color(0xFF2B2F3D),
    border = Color(0xFF3A3F52),
    prefix = Color(0xFF7B859D),
    spDelta = Color(0xFF56D4DD),
    bytes = Color(0xFF7FB38A),
    mnemonic = Color(0xFF56D4DD),
    callMnem = Color(0xFFC084FC),
    branchMnem = Color(0xFF4ADE80),
    retMnem = Color(0xFFF87171),
    dataMnem = Color(0xFFFBBF24),
    register = Color(0xFFF6C177),
    immediate = Color(0xFFA6E3A1),
    symbol = Color(0xFF82B1FF),
    text = Color(0xFFE6E9F0),
    comment = Color(0xFF6E7A94),
    autoComment = Color(0xFF5F6D89),
    xref = Color(0xFF4FC3F7),
    exportBanner = Color(0xFFF6C177),
    highlightBg = Color(0xFF5A4517),
    selectBg = Color(0xFF243B55),
    flowArrow = Color(0xFF4FC3F7)
)

private val ClassicLightSyntax = IdaSyntaxColors(
    isDark = false,
    bg = Color(0xFFFFFFFF),
    surface = Color(0xFFF2F4F7),
    panel = Color(0xFFE6EAF0),
    border = Color(0xFFD0D7DE),
    prefix = Color(0xFF6E7781),
    spDelta = Color(0xFF008080),
    bytes = Color(0xFF59636E),
    mnemonic = Color(0xFF0000A8),
    callMnem = Color(0xFF7C0088),
    branchMnem = Color(0xFF006D2C),
    retMnem = Color(0xFFB30000),
    dataMnem = Color(0xFF9A6700),
    register = Color(0xFF000080),
    immediate = Color(0xFF008000),
    symbol = Color(0xFF005CC5),
    text = Color(0xFF1F2328),
    comment = Color(0xFF007000),
    autoComment = Color(0xFF4F7942),
    xref = Color(0xFF0969DA),
    exportBanner = Color(0xFF8A4B00),
    highlightBg = Color(0xFFFFF3A0),
    selectBg = Color(0xFFD6E9FF),
    flowArrow = Color(0xFF0969DA)
)

val LocalIdaColors = staticCompositionLocalOf { IdaDarkSyntax }

val IdaMonoStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontSize = 12.sp,
    lineHeight = 16.sp
)

private val IdaTypography = Typography(
    titleMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 15.sp),
    bodyMedium = TextStyle(fontSize = 13.sp, lineHeight = 18.sp),
    bodySmall = TextStyle(fontSize = 11.sp, lineHeight = 15.sp),
    labelMedium = TextStyle(fontWeight = FontWeight.Medium, fontSize = 11.sp)
)

@Composable
fun IdaRsTheme(
    themePreset: IdaThemePreset = IdaThemePreset.IDA_DARK,
    content: @Composable () -> Unit
) {
    val syntax = when (themePreset) {
        IdaThemePreset.IDA_DARK -> IdaDarkSyntax
        IdaThemePreset.DARCULA -> DarculaSyntax
        IdaThemePreset.DARK_PRO -> DarkProSyntax
        IdaThemePreset.CLASSIC_LIGHT -> ClassicLightSyntax
    }
    val scheme = if (syntax.isDark) {
        darkColorScheme(
            primary = syntax.mnemonic,
            onPrimary = Color(0xFF0B1929),
            secondary = syntax.register,
            onSecondary = Color(0xFF1A1610),
            tertiary = syntax.callMnem,
            background = syntax.bg,
            onBackground = syntax.text,
            surface = syntax.surface,
            onSurface = syntax.text,
            surfaceVariant = syntax.panel,
            onSurfaceVariant = syntax.prefix,
            outline = syntax.border
        )
    } else {
        lightColorScheme(
            primary = syntax.xref,
            onPrimary = Color.White,
            secondary = syntax.dataMnem,
            background = syntax.bg,
            onBackground = syntax.text,
            surface = syntax.surface,
            onSurface = syntax.text,
            surfaceVariant = syntax.panel,
            onSurfaceVariant = syntax.prefix,
            outline = syntax.border
        )
    }

    CompositionLocalProvider(LocalIdaColors provides syntax) {
        MaterialTheme(
            colorScheme = scheme,
            typography = IdaTypography,
            content = content
        )
    }
}
