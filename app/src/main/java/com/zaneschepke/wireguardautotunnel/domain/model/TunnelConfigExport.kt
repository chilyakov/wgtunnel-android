
package com.zaneschepke.wireguardautotunnel.domain.model

import com.zaneschepke.wireguardautotunnel.domain.enums.TransportMode
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Metadata stored in comments in exported .conf files.
 *
 * The SOCKS5 password is only Base64URL-encoded, not encrypted.
 */
object TunnelConfigExport {

    private const val PREFIX = "# WG-Tunnel-"
    private const val TRANSPORT_KEY = "Transport"
    private const val HOST_KEY = "SOCKS5-Host"
    private const val PORT_KEY = "SOCKS5-Port"
    private const val USERNAME_KEY = "SOCKS5-Username"
    private const val PASSWORD_KEY = "SOCKS5-Password"

    data class ImportedConfig(
        val quickConfig: String,
        val transportMode: TransportMode = TransportMode.DIRECT,
        val socks5Host: String? = null,
        val socks5Port: Int? = null,
        val socks5Username: String? = null,
        val socks5Password: String? = null,
    )

    fun appendMetadata(quickConfig: String, tunnel: TunnelConfig): String {
        if (tunnel.transportMode != TransportMode.SOCKS5) return quickConfig

        val host = tunnel.socks5Host
            ?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("SOCKS5 host is missing")
        val port = tunnel.socks5Port
            ?.takeIf { it in 1..65535 }
            ?: throw IllegalArgumentException("Invalid SOCKS5 port")

        require(host.none { it.isWhitespace() || it.isISOControl() }) {
            "Invalid SOCKS5 host"
        }

        val username = tunnel.socks5Username.orEmpty()
        val password = tunnel.socks5Password.orEmpty()

        require(username.isEmpty() == password.isEmpty()) {
            "SOCKS5 username and password must both be set or both be empty"
        }
        require(username.toByteArray(StandardCharsets.UTF_8).size <= 255) {
            "SOCKS5 username is too long"
        }
        require(password.toByteArray(StandardCharsets.UTF_8).size <= 255) {
            "SOCKS5 password is too long"
        }

        val metadata = buildList {
            add(metadataLine(TRANSPORT_KEY, "SOCKS5"))
            add(metadataLine(HOST_KEY, encode(host)))
            add(metadataLine(PORT_KEY, port.toString()))
            if (username.isNotEmpty()) {
                add(metadataLine(USERNAME_KEY, encode(username)))
                add(metadataLine(PASSWORD_KEY, encode(password)))
            }
        }

        val lines = quickConfig.removePrefix("\uFEFF").lines().toMutableList()
        val firstSectionIndex = lines.indexOfFirst { it.trim().startsWith("[") }

        require(firstSectionIndex >= 0) {
            "WireGuard configuration has no section"
        }

        // Insert after the existing name/header comments and before [Interface].
        lines.addAll(firstSectionIndex, metadata)
        return lines.joinToString("\n")
    }

    fun extractMetadata(rawConfig: String): ImportedConfig {
        val lines = rawConfig.removePrefix("\uFEFF").lines()
        val metadata = linkedMapOf<String, String>()
        val configLines = mutableListOf<String>()

        var inHeader = true

        for (line in lines) {
            val trimmed = line.trim()

            if (inHeader && trimmed.startsWith("[")) {
                inHeader = false
            }

            if (inHeader && trimmed.startsWith(PREFIX)) {
                val entry = trimmed.removePrefix(PREFIX)
                val separator = entry.indexOf('=')
                require(separator > 0) { "Malformed WG Tunnel metadata" }

                val key = entry.substring(0, separator).trim()
                val value = entry.substring(separator + 1).trim()

                require(key in setOf(
                    TRANSPORT_KEY,
                    HOST_KEY,
                    PORT_KEY,
                    USERNAME_KEY,
                    PASSWORD_KEY,
                )) {
                    "Unknown WG Tunnel metadata key"
                }
                require(metadata.put(key, value) == null) {
                    "Duplicate WG Tunnel metadata key"
                }
            } else {
                configLines.add(line)
            }
        }


        if (metadata.isEmpty()) {
            return ImportedConfig(quickConfig = rawConfig)
        }

        require(metadata[TRANSPORT_KEY] == "SOCKS5") {
            "Unsupported WG Tunnel transport metadata"
        }

        val host = decode(metadata[HOST_KEY] ?: error("SOCKS5 host metadata is missing"))
        require(host.isNotBlank() && host.none { it.isWhitespace() || it.isISOControl() }) {
            "Invalid SOCKS5 host metadata"
        }

        val port = metadata[PORT_KEY]
            ?.toIntOrNull()
            ?.takeIf { it in 1..65535 }
            ?: throw IllegalArgumentException("Invalid SOCKS5 port metadata")

        val username = metadata[USERNAME_KEY]?.let(::decode)
        val password = metadata[PASSWORD_KEY]?.let(::decode)

        require((username == null) == (password == null)) {
            "Incomplete SOCKS5 credentials metadata"
        }
        require(username.orEmpty().toByteArray(StandardCharsets.UTF_8).size <= 255) {
            "SOCKS5 username metadata is too long"
        }
        require(password.orEmpty().toByteArray(StandardCharsets.UTF_8).size <= 255) {
            "SOCKS5 password metadata is too long"
        }

        return ImportedConfig(
            quickConfig = configLines.joinToString("\n"),
            transportMode = TransportMode.SOCKS5,
            socks5Host = host,
            socks5Port = port,
            socks5Username = username,
            socks5Password = password,
        )
    }

    private fun metadataLine(key: String, value: String): String =
        "$PREFIX$key = $value"

    private fun encode(value: String): String =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(value.toByteArray(StandardCharsets.UTF_8))

    private fun decode(value: String): String =
        try {
            String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid Base64URL in WG Tunnel metadata")
        }
}
