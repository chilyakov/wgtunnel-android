
package com.zaneschepke.wireguardautotunnel.domain.model

import com.zaneschepke.wireguardautotunnel.domain.enums.TransportMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelConfigExportTest {

    private val wireGuardConfig =
        """
        # Name = Test tunnel
        [Interface]
        PrivateKey = test-private-key
        Address = 10.0.0.2/32

        [Peer]
        PublicKey = test-public-key
        Endpoint = example.com:51820
        AllowedIPs = 0.0.0.0/0
        """.trimIndent()

    @Test
    fun `SOCKS5 metadata round trips with credentials`() {
        val tunnel = TunnelConfig(
            name = "Test tunnel",
            quickConfig = wireGuardConfig,
            transportMode = TransportMode.SOCKS5,
            socks5Host = "proxy.example.com",
            socks5Port = 5678,
            socks5Username = "user",
            socks5Password = "secret",
        )

        val exported = TunnelConfigExport.appendMetadata(wireGuardConfig, tunnel)
        val imported = TunnelConfigExport.extractMetadata(exported)

        assertEquals(TransportMode.SOCKS5, imported.transportMode)
        assertEquals("proxy.example.com", imported.socks5Host)
        assertEquals(5678, imported.socks5Port)
        assertEquals("user", imported.socks5Username)
        assertEquals("secret", imported.socks5Password)
        assertEquals(wireGuardConfig, imported.quickConfig)
    }

    @Test
    fun `SOCKS5 metadata round trips without credentials`() {
        val tunnel = TunnelConfig(
            name = "Test tunnel",
            quickConfig = wireGuardConfig,
            transportMode = TransportMode.SOCKS5,
            socks5Host = "proxy.example.com",
            socks5Port = 5678,
        )

        val exported = TunnelConfigExport.appendMetadata(wireGuardConfig, tunnel)
        val imported = TunnelConfigExport.extractMetadata(exported)

        assertEquals(TransportMode.SOCKS5, imported.transportMode)
        assertEquals("proxy.example.com", imported.socks5Host)
        assertEquals(5678, imported.socks5Port)
        assertNull(imported.socks5Username)
        assertNull(imported.socks5Password)
        assertEquals(wireGuardConfig, imported.quickConfig)
    }

    @Test
    fun `Unicode credentials round trip`() {
        val tunnel = TunnelConfig(
            name = "Test tunnel",
            quickConfig = wireGuardConfig,
            transportMode = TransportMode.SOCKS5,
            socks5Host = "прокси.example",
            socks5Port = 5678,
            socks5Username = "пользователь",
            socks5Password = "пароль🔐",
        )

        val imported = TunnelConfigExport.extractMetadata(
            TunnelConfigExport.appendMetadata(wireGuardConfig, tunnel),
        )

        assertEquals("прокси.example", imported.socks5Host)
        assertEquals("пользователь", imported.socks5Username)
        assertEquals("пароль🔐", imported.socks5Password)
    }

    @Test
    fun `DIRECT config does not get metadata`() {
        val tunnel = TunnelConfig(
            name = "Test tunnel",
            quickConfig = wireGuardConfig,
        )

        val exported = TunnelConfigExport.appendMetadata(wireGuardConfig, tunnel)
        val imported = TunnelConfigExport.extractMetadata(exported)

        assertEquals(wireGuardConfig, exported)
        assertEquals(wireGuardConfig, imported.quickConfig)
        assertEquals(TransportMode.DIRECT, imported.transportMode)
        assertNull(imported.socks5Host)
    }

    @Test
    fun `legacy config imports as DIRECT`() {
        val imported = TunnelConfigExport.extractMetadata(wireGuardConfig)

        assertEquals(TransportMode.DIRECT, imported.transportMode)
        assertEquals(wireGuardConfig, imported.quickConfig)
        assertNull(imported.socks5Host)
        assertNull(imported.socks5Port)
    }

    @Test
    fun `metadata is placed after name and before interface`() {
        val tunnel = TunnelConfig(
            name = "Test tunnel",
            quickConfig = wireGuardConfig,
            transportMode = TransportMode.SOCKS5,
            socks5Host = "proxy.example.com",
            socks5Port = 5678,
        )

        val exported = TunnelConfigExport.appendMetadata(wireGuardConfig, tunnel)
        val lines = exported.lines()

        assertTrue(lines[0].startsWith("# Name ="))
        assertTrue(lines[1].startsWith("# WG-Tunnel-Transport"))
        assertTrue(lines.any { it == "[Interface]" })
    }

    @Test
    fun `metadata is removed from imported WireGuard config`() {
        val tunnel = TunnelConfig(
            name = "Test tunnel",
            quickConfig = wireGuardConfig,
            transportMode = TransportMode.SOCKS5,
            socks5Host = "proxy.example.com",
            socks5Port = 5678,
        )

        val imported = TunnelConfigExport.extractMetadata(
            TunnelConfigExport.appendMetadata(wireGuardConfig, tunnel),
        )

        assertFalse(imported.quickConfig.contains("WG-Tunnel-"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `invalid port is rejected on export`() {
        TunnelConfigExport.appendMetadata(
            wireGuardConfig,
            TunnelConfig(
                name = "Test tunnel",
                quickConfig = wireGuardConfig,
                transportMode = TransportMode.SOCKS5,
                socks5Host = "proxy.example.com",
                socks5Port = 70000,
            ),
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun `incomplete credentials are rejected on export`() {
        TunnelConfigExport.appendMetadata(
            wireGuardConfig,
            TunnelConfig(
                name = "Test tunnel",
                quickConfig = wireGuardConfig,
                transportMode = TransportMode.SOCKS5,
                socks5Host = "proxy.example.com",
                socks5Port = 5678,
                socks5Username = "user",
            ),
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun `invalid metadata encoding is rejected`() {
        val malformed = """
            # Name = Test tunnel
            # WG-Tunnel-Transport = SOCKS5
            # WG-Tunnel-SOCKS5-Host = !!!
            # WG-Tunnel-SOCKS5-Port = 5678
            [Interface]
            PrivateKey = test
        """.trimIndent()

        TunnelConfigExport.extractMetadata(malformed)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `incomplete metadata credentials are rejected`() {
        val malformed = """
            # Name = Test tunnel
            # WG-Tunnel-Transport = SOCKS5
            # WG-Tunnel-SOCKS5-Host = cHJveHkuZXhhbXBsZS5jb20
            # WG-Tunnel-SOCKS5-Port = 5678
            # WG-Tunnel-SOCKS5-Username = dXNlcg
            [Interface]
            PrivateKey = test
        """.trimIndent()

        TunnelConfigExport.extractMetadata(malformed)
    }
}
