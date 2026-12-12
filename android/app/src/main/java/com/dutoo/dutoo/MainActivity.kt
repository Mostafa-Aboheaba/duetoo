package com.dutoo.dutoo

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.dutoo.dutoo.protocol.NetworkClients
import com.dutoo.dutoo.protocol.PrefsHostPinStore
import com.google.android.material.button.MaterialButton
import com.google.android.material.textfield.TextInputEditText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {
    
    private lateinit var ipInput: TextInputEditText
    private lateinit var connectButton: MaterialButton
    private lateinit var scanQrButton: MaterialButton
    private lateinit var autoDiscoverButton: MaterialButton
    private lateinit var cableButton: MaterialButton
    private lateinit var forgetMacButton: MaterialButton
    private lateinit var progressBar: ProgressBar
    private lateinit var statusLine: TextView
    private var cableAdb = false
    
    private val discovery by lazy { DiscoveryService(this) }
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        
        initViews()
        BrandLockupPlayer.bind(findViewById(R.id.logoImage))
        handleIntent(intent)
    }
    
    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        intent?.let { handleIntent(it) }
    }
    
    private fun initViews() {
        ipInput = findViewById(R.id.ipInput)
        connectButton = findViewById(R.id.connectButton)
        scanQrButton = findViewById(R.id.scanQrButton)
        autoDiscoverButton = findViewById(R.id.autoDiscoverButton)
        cableButton = findViewById(R.id.cableButton)
        forgetMacButton = findViewById(R.id.forgetMacButton)
        progressBar = findViewById(R.id.progressBar)
        statusLine = findViewById(R.id.statusLine)
        
        connectButton.setOnClickListener {
            val host = ipInput.text?.toString()?.trim() ?: ""
            if (host.isNotEmpty()) {
                connectToHost(host)
            } else {
                Toast.makeText(this, "Please enter IP address", Toast.LENGTH_SHORT).show()
            }
        }
        
        scanQrButton.setOnClickListener {
            Toast.makeText(this, "QR scanning not implemented in MVP", Toast.LENGTH_SHORT).show()
        }
        
        autoDiscoverButton.setOnClickListener {
            autoDiscover()
        }

        cableButton.setOnClickListener {
            if (CableLink.problem(adb = cableAdb, portOpen = true) == CableProblem.DEBUGGING_OFF) {
                statusLine.text = getString(R.string.cable_debugging)
                return@setOnClickListener
            }
            connectToHost(
                CableLink.HOST,
                remember = false,
                failureMessage = getString(R.string.cable_tunnel)
            )
        }

        forgetMacButton.setOnClickListener {
            PrefsHostPinStore(this).forgetAll()
            Toast.makeText(this, R.string.forgot_this_mac, Toast.LENGTH_SHORT).show()
        }
        
        // Load saved IP
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        val savedIp = prefs.getString("last_ip", "")
        ipInput.setText(savedIp)
    }
    
    private fun handleIntent(intent: Intent) {
        // Handle deep link from QR code
        if (intent.action == Intent.ACTION_VIEW) {
            intent.data?.let { uri ->
                // Format: duetoo://192.168.1.100:7100
                val host = "${uri.host}:${uri.port}"
                ipInput.setText(host)
                connectToHost(host)
            }
        }
    }
    
    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(CableLink.ACTION)
        val sticky = when (CableLink.receiverMode(Build.VERSION.SDK_INT)) {
            CableReceiverMode.EXPORTED ->
                registerReceiver(cableReceiver, filter, Context.RECEIVER_EXPORTED)
            CableReceiverMode.LEGACY ->
                registerReceiver(cableReceiver, filter)
        }
        applyCable(sticky)
    }

    override fun onStop() {
        unregisterReceiver(cableReceiver)
        super.onStop()
    }

    private val cableReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            applyCable(intent)
        }
    }

    private fun usbDeviceAttached(): Boolean {
        val manager = getSystemService(USB_SERVICE) as? UsbManager ?: return false
        return manager.deviceList.isNotEmpty()
    }

    private fun applyCable(intent: Intent?) {
        val signals = CableLink.signalsFromSticky(
            stickyPresent = intent != null,
            connected = intent?.getBooleanExtra("connected", false) == true,
            configured = intent?.getBooleanExtra("configured", false) == true,
            adb = intent?.getBooleanExtra("adb", false) == true,
            usbDeviceAttached = usbDeviceAttached()
        )
        val decision = CableLink.decide(signals)
        cableAdb = decision.assumeAdbEnabled
        cableButton.visibility = if (decision.buttonVisible) {
            View.VISIBLE
        } else {
            View.GONE
        }
    }

    private fun connectToHost(
        host: String,
        remember: Boolean = true,
        failureMessage: String? = null
    ) {
        if (remember) {
            val prefs = getSharedPreferences("settings", MODE_PRIVATE)
            prefs.edit().putString("last_ip", host).apply()
        }
        
        // Show progress
        setLoading(true)
        
        // Test connection (construct Keystore client off main)
        lifecycleScope.launch {
            try {
                val connected = withContext(Dispatchers.IO) {
                    val client = NetworkClients.production(host, this@MainActivity)
                    client.testConnection()
                }
                
                if (connected) {
                    // Start display activity
                    val intent = Intent(this@MainActivity, DisplayActivity::class.java)
                    intent.putExtra("host", host)
                    startActivity(intent)
                    setLoading(false)
                } else {
                    setLoading(false)
                    statusLine.text = failureMessage
                        ?: getString(R.string.connection_failed, host)
                }
            } catch (e: Exception) {
                setLoading(false)
                statusLine.text = failureMessage
                    ?: e.message
                    ?: getString(R.string.connection_failed, host)
            }
        }
    }
    
    private fun autoDiscover() {
        setLoading(true)
        
        lifecycleScope.launch {
            try {
                val hosts = discovery.discoverHosts()
                
                setLoading(false)
                
                if (hosts.isNotEmpty()) {
                    val host = hosts.first()
                    ipInput.setText(host)
                    Toast.makeText(
                        this@MainActivity,
                        "Found: $host",
                        Toast.LENGTH_SHORT
                    ).show()
                } else {
                    statusLine.text = getString(R.string.same_network_hint)
                }
            } catch (e: Exception) {
                setLoading(false)
                Toast.makeText(
                    this@MainActivity,
                    "Discovery failed: ${e.message}",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }
    
    private fun setLoading(loading: Boolean) {
        progressBar.visibility = if (loading) View.VISIBLE else View.GONE
        connectButton.isEnabled = !loading
        scanQrButton.isEnabled = !loading
        autoDiscoverButton.isEnabled = !loading
        cableButton.isEnabled = !loading
        if (loading) {
            statusLine.text = getString(R.string.connecting)
        }
    }
}
