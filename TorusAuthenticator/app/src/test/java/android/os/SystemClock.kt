// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package android.os

object SystemClock {
    fun elapsedRealtime() = System.nanoTime() / 1_000_000
}
