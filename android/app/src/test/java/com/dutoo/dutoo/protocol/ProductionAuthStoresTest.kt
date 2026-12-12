package com.dutoo.dutoo.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Spec 012 FR-020 / FR-030: production path must use non-exportable Keystore
 * keys and pinned-host prefs — never SoftDeviceKeyStore / InMemoryHostPinStore.
 */
class ProductionAuthStoresTest {

    @Test
    fun productionStoreTypes_areKeystoreAndPrefs_neverSoft() {
        val types = NetworkClients.productionStoreTypes()
        assertEquals(KeystoreDeviceKeyStore::class.java, types.deviceKeyStore)
        assertEquals(PrefsHostPinStore::class.java, types.hostPinStore)
        assertNotEquals(SoftDeviceKeyStore::class.java, types.deviceKeyStore)
        assertNotEquals(InMemoryHostPinStore::class.java, types.hostPinStore)
    }

    @Test
    fun productionCallSites_useNetworkClientsFactory() {
        val displayText = readMainSource("DisplayActivity.kt")
        val mainText = readMainSource("MainActivity.kt")

        assertTrue(
            "DisplayActivity must construct via NetworkClients.production",
            displayText.contains("NetworkClients.production(")
        )
        assertTrue(
            "MainActivity must construct via NetworkClients.production",
            mainText.contains("NetworkClients.production(")
        )
        assertTrue(
            "DisplayActivity must not construct SoftDeviceKeyStore",
            !displayText.contains("SoftDeviceKeyStore")
        )
        assertTrue(
            "MainActivity must not construct SoftDeviceKeyStore",
            !mainText.contains("SoftDeviceKeyStore")
        )
        assertTrue(
            "DisplayActivity must not call NetworkClient(host) directly",
            !Regex("""NetworkClient\s*\(\s*host""").containsMatchIn(displayText)
        )
        assertTrue(
            "MainActivity must not call NetworkClient(host) directly",
            !Regex("""NetworkClient\s*\(\s*host""").containsMatchIn(mainText)
        )
    }

    @Test
    fun networkClient_exposesStoreTypesForAssertions() {
        val soft = SoftDeviceKeyStore()
        val pins = InMemoryHostPinStore()
        val client = com.dutoo.dutoo.NetworkClient(
            hostAndPort = "127.0.0.1:7100",
            deviceKeys = soft,
            hostPins = pins,
            deviceName = "Unit"
        )
        assertEquals(SoftDeviceKeyStore::class.java, client.deviceKeyStoreType)
        assertEquals(InMemoryHostPinStore::class.java, client.hostPinStoreType)
        assertNotEquals(
            NetworkClients.productionStoreTypes().deviceKeyStore,
            client.deviceKeyStoreType
        )
    }

    @Test
    fun factorySource_neverConstructsSoftDefaults() {
        val text = readProtocolSource("NetworkClients.kt")
        assertTrue(text.contains("KeystoreDeviceKeyStore"))
        assertTrue(text.contains("PrefsHostPinStore"))
        assertTrue(
            "factory must reject SoftDeviceKeyStore",
            text.contains("SoftDeviceKeyStore")
        )
        assertTrue(!text.contains("SoftDeviceKeyStore("))
        assertTrue(!text.contains("InMemoryHostPinStore("))
    }

    @Test
    fun displayLayout_includesViewOnlyChip() {
        val layout = sequenceOf(
            File("src/main/res/layout/activity_display.xml"),
            File("app/src/main/res/layout/activity_display.xml"),
            File(
                System.getProperty("user.dir"),
                "src/main/res/layout/activity_display.xml"
            )
        ).first { it.isFile }
        val text = layout.readText()
        assertTrue(text.contains("android:id=\"@+id/viewOnlyChip\""))
        assertTrue(text.contains("@string/view_only"))
    }

    private fun readMainSource(name: String): String =
        sequenceOf(
            File("src/main/java/com/dutoo/dutoo/$name"),
            File("app/src/main/java/com/dutoo/dutoo/$name"),
            File(
                System.getProperty("user.dir"),
                "src/main/java/com/dutoo/dutoo/$name"
            )
        ).first { it.isFile }.readText()

    private fun readProtocolSource(name: String): String =
        sequenceOf(
            File("src/main/java/com/dutoo/dutoo/protocol/$name"),
            File("app/src/main/java/com/dutoo/dutoo/protocol/$name"),
            File(
                System.getProperty("user.dir"),
                "src/main/java/com/dutoo/dutoo/protocol/$name"
            )
        ).first { it.isFile }.readText()
}
