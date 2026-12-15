package com.nishef.ktest

internal fun settingsParent(category: Int, fromSearch: Boolean, fromConnect: Boolean): Int =
    if ((category in 10..18 || category == 2) && !fromSearch && !fromConnect) 1 else -1

internal fun settingsDepth(category: Int): Int = when (category) {
    -1 -> 0
    2, in 10..18 -> 2
    else -> 1
}
