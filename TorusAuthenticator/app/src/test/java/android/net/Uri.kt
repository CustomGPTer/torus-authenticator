// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package android.net

data class Uri(private val value: String) {
    val scheme: String get() = value.substringBefore(':')
    override fun toString() = value
    companion object {
        fun parse(value: String) = Uri(value)
    }
}
