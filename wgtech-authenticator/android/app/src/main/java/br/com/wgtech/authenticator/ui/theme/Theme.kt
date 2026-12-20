package br.com.wgtech.authenticator.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

val Graphite = Color(0xFF15181D)
val GraphiteCard = Color(0xFF1F242B)
val GraphiteLine = Color(0xFF2E353F)
val ElectricBlue = Color(0xFF1F6BFF)
val ElectricBlueLight = Color(0xFF3D8BFF)
val Cyan = Color(0xFF22D3EE)
val TextMain = Color(0xFFE9EEF5)
val TextMuted = Color(0xFF9AA6B5)
val Danger = Color(0xFFEF4444)
val Success = Color(0xFF22C55E)

private val Colors = darkColorScheme(
    primary = ElectricBlue,
    onPrimary = Color.White,
    secondary = Cyan,
    onSecondary = Graphite,
    background = Graphite,
    onBackground = TextMain,
    surface = GraphiteCard,
    onSurface = TextMain,
    surfaceVariant = GraphiteCard,
    onSurfaceVariant = TextMuted,
    outline = GraphiteLine,
    error = Danger,
    onError = Color.White,
)

private val AppTypography = Typography(
    headlineMedium = TextStyle(fontWeight = FontWeight.Bold, fontSize = 26.sp),
    titleLarge = TextStyle(fontWeight = FontWeight.Bold, fontSize = 21.sp),
    titleMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 17.sp),
    bodyLarge = TextStyle(fontSize = 17.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontSize = 15.sp, lineHeight = 21.sp),
    labelLarge = TextStyle(fontWeight = FontWeight.Bold, fontSize = 17.sp),
)

@Composable
fun WGTechTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = Colors, typography = AppTypography, content = content)
}
