package monster.mycontact.android.e2e

import java.math.BigDecimal
import java.math.RoundingMode

/**
 * A position on an address ("ge": "lat,lon", at most 6 decimals): set by a pin on a map, exported as vCard GEO.
 * The same rules as the web's src/e2e/geo.js.
 */
object Geo {
    private val GEO = Regex("^(-?\\d{1,2}(?:\\.\\d{1,6})?),(-?\\d{1,3}(?:\\.\\d{1,6})?)$")

    /** Latitude and longitude of a valid position text, or null. */
    fun parse(value: String?): Pair<Double, Double>? {
        val m = GEO.matchEntire(value ?: return null) ?: return null
        val lat = m.groupValues[1].toDouble()
        val lon = m.groupValues[2].toDouble()
        return if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180) lat to lon else null
    }

    fun valid(value: String?): Boolean = parse(value) != null

    private fun num(x: Double): String = BigDecimal(x).setScale(6, RoundingMode.HALF_UP).stripTrailingZeros().toPlainString().let {
        if (it == "-0") "0" else it
    }

    /** The position text of numbers: 6 decimals at most, no trailing zeros. */
    fun format(lat: Double, lon: Double): String {
        val wrapped = ((lon + 180) % 360 + 360) % 360 - 180
        return num(lat.coerceIn(-90.0, 90.0)) + "," + num(wrapped)
    }}
