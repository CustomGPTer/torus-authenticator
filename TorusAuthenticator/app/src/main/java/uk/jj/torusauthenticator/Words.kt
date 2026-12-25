// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

/**
 * The importer and the backup files write their messages in English, where the checks and tests read them.
 * They are put into the language being shown only here, as they reach the screen. In English they come out unchanged.
 */
internal object Words {
    fun show(message: String): String {
        exact[message]?.let { return Str.t(it) }
        for ((pattern, id) in patterns) pattern.matchEntire(message)?.let { found ->
            val parts = found.groupValues.drop(1)
            // The last part of an import note is a message of its own.
            return Str.f(id, *(if (id in notes) parts.dropLast(1) + show(parts.last()) else parts).toTypedArray())
        }
        return message
    }

    private val notes = setOf(R.string.note_entry, R.string.note_entry_skipped_named, R.string.note_entry_skipped, R.string.note_qr_skipped)

    /** The most exact first: a skipped entry also looks like an ordinary note. */
    private val patterns = listOf(
        Regex("Entry (\\d+), (.*) · Skipped\\. (.+)", RegexOption.DOT_MATCHES_ALL) to R.string.note_entry_skipped_named,
        Regex("Entry (\\d+) · Skipped\\. (.+)", RegexOption.DOT_MATCHES_ALL) to R.string.note_entry_skipped,
        Regex("QR (\\d+), entry (\\d+) · Skipped\\. (.+)", RegexOption.DOT_MATCHES_ALL) to R.string.note_qr_skipped,
        Regex("Invalid (\\S+)\\. Use a whole number in the supported range\\.", RegexOption.DOT_MATCHES_ALL) to R.string.w_invalid_field,
        Regex("Code length (-?\\d+) is unsupported\\. Torus accepts 6 or 8 digits\\.", RegexOption.DOT_MATCHES_ALL) to R.string.w_code_length,
        Regex("TOTP period (-?\\d+) seconds is unsupported\\. Torus accepts 30 or 60 seconds\\.", RegexOption.DOT_MATCHES_ALL) to R.string.w_totp_period,
        Regex("Torus could not verify “(.*)”\\. Check the file before relying on it, or download a fresh copy\\.", RegexOption.DOT_MATCHES_ALL) to R.string.w_could_not_verify,
        Regex("Torus could not continue saving “(.*)”\\. Check the folder before trying again\\.", RegexOption.DOT_MATCHES_ALL) to R.string.w_could_not_save,
        Regex("Entry (\\d+), (.*) · (.+)", RegexOption.DOT_MATCHES_ALL) to R.string.note_entry,
    )

    private val exact = mapOf(
        "Choose a Torus, Aegis or 2FAS backup." to R.string.w_choose_a_torus_aegis_or_2fas,
        "Invalid setup key or account data." to R.string.w_invalid_setup_key_or_account_data,
        "This Aegis backup version is unsupported." to R.string.w_this_aegis_backup_version_is_unsupported,
        "This Aegis database version is unsupported." to R.string.w_this_aegis_database_version_is_unsupported,
        "Used the first group. Torus allows one group per account." to R.string.w_used_the_first_group_torus_allows,
        "This 2FAS backup version is unsupported. Export a 2FAS schema 4 backup." to R.string.w_this_2fas_backup_version_is_unsupported,
        "Unsupported authenticator type." to R.string.w_unsupported_authenticator_type,
        "Normalised Steam Guard to 5 characters, 30 seconds and SHA-1." to R.string.w_normalised_steam_guard_to_5_characters,
        "Unsupported hash algorithm." to R.string.w_unsupported_hash_algorithm,
        "Invalid HOTP counter." to R.string.w_invalid_hotp_counter,
        "The QR issuer and label name different services." to R.string.w_the_qr_issuer_and_label_name,
        "Invalid account data." to R.string.w_invalid_account_data,
        "Unsupported code length." to R.string.w_unsupported_code_length,
        "A Google transfer number exceeds its valid range." to R.string.w_a_google_transfer_number_exceeds_its,
        "This download expired or its saved data is unreadable. Start a new download." to R.string.w_this_download_expired_or_its_saved,
        "The staged backup failed its integrity check. The selected file was left unchanged. Start a new download." to R.string.w_the_staged_backup_failed_its_integrity,
        "Choose a folder to save a new encrypted backup. Any earlier selected file was left unchanged." to R.string.w_choose_a_folder_to_save_a,
        "The selected folder could not be checked. Try again or choose a different folder." to R.string.w_the_selected_folder_could_not_be,
        "The selected folder could not create a backup file. Choose a different folder." to R.string.w_the_selected_folder_could_not_create,
        "The provider returned an existing file. Torus left it as it was. Choose a different folder." to R.string.w_the_provider_returned_an_existing_file,
    )
}
