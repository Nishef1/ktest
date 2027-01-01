package com.nishef.ktest

import android.content.Context
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter

internal class QrPixels(val size: Int, val pixels: IntArray)

internal fun qrPixels(text: String): QrPixels? = runCatching {
    val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0,
        mapOf(EncodeHintType.MARGIN to 2, EncodeHintType.CHARACTER_SET to "UTF-8"))
    val size = matrix.width
    QrPixels(size, IntArray(size * size) { if (matrix.get(it % size, it / size)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt() })
}.getOrNull()

internal fun readQr(width: Int, height: Int, pixels: IntArray): String? = runCatching {
    MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(width, height, pixels))),
        mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)).text
}.getOrNull()

internal fun readQr(context: Context, image: Uri): String? = runCatching {
    val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(context.contentResolver, image)) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val largest = maxOf(info.size.width, info.size.height)
        if (largest > 2000) decoder.setTargetSize((info.size.width * 2000L / largest).toInt().coerceAtLeast(1),
            (info.size.height * 2000L / largest).toInt().coerceAtLeast(1))
    }
    val pixels = IntArray(bitmap.width * bitmap.height)
    bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
    readQr(bitmap.width, bitmap.height, pixels)
}.getOrNull()

internal fun readSmallText(context: Context, file: Uri): String? = runCatching {
    context.contentResolver.openInputStream(file)?.use { stream ->
        val limit = 1_048_576
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(16_384)
        while (out.size() <= limit) {
            val count = stream.read(buffer)
            if (count < 0) break
            out.write(buffer, 0, count)
        }
        if (out.size() > limit) null else out.toString("UTF-8")
    }
}.getOrNull()

@Composable
internal fun QrImage(text: String, label: String, modifier: Modifier = Modifier) {
    val image = remember(text) {
        qrPixels(text)?.let { Bitmap.createBitmap(it.pixels, it.size, it.size, Bitmap.Config.ARGB_8888).asImageBitmap() }
    }
    if (image == null) Note("This is too long for a QR code. Copy the link instead.", Tone.Warn)
    else Box(modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Image(image, label, Modifier.widthIn(max = 240.dp).fillMaxWidth().aspectRatio(1f)
            .background(Color.White, RoundedCornerShape(16.dp)).padding(8.dp), filterQuality = FilterQuality.None)
    }
}
