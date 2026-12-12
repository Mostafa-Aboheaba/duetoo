package com.dutoo.dutoo

import android.annotation.SuppressLint
import android.os.Bundle
import android.os.SystemClock
import android.util.DisplayMetrics
import android.view.Gravity
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.dutoo.dutoo.protocol.ClientAuthState
import com.dutoo.dutoo.protocol.DevicePermission
import com.dutoo.dutoo.protocol.NetworkClients
import com.dutoo.dutoo.protocol.PairingUiState
import com.google.android.material.button.MaterialButton
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@SuppressLint("ClickableViewAccessibility")
class DisplayActivity : AppCompatActivity() {

    private lateinit var videoSurface: SurfaceView
    private lateinit var statusOverlay: View
    private lateinit var statusText: TextView
    private lateinit var disconnectButton: MaterialButton
    private lateinit var loadingProgress: ProgressBar
    private lateinit var waitingGroup: View
    private lateinit var viewOnlyChip: TextView
    private lateinit var pairingOverlay: LinearLayout
    private lateinit var pairingHostText: TextView
    private lateinit var pairingCodeText: TextView
    private lateinit var pairingHintText: TextView
    private lateinit var pairingCountdownText: TextView
    private lateinit var pairingCancelButton: MaterialButton

    private var networkClient: NetworkClient? = null
    private var videoDecoder: VideoDecoder? = null
    private var touchHandler: TouchHandler? = null

    private var host: String = ""
    private var videoWidth = 0
    private var videoHeight = 0
    private var fitted = FittedVideo(0, 0, 0, 0)
    private var appliedFit: FittedVideo? = null
    private val decoderAttach = DecoderAttach()
    private val touchCoalescer = TouchCoalescer()
    private val touchLock = Any()
    private var touchDraining = false
    private var surfaceGeneration = 0
    private var surfaceWidth = 0
    private var surfaceHeight = 0
    private var viewOnly = true
    private var pairingCountdownJob: Job? = null
    private var pairingDeadlineElapsedMs: Long = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        hideSystemUI()
        setContentView(R.layout.activity_display)

        host = intent.getStringExtra("host") ?: ""

        initViews()
        startStreaming()
    }

    private fun initViews() {
        videoSurface = findViewById(R.id.videoSurface)
        statusOverlay = findViewById(R.id.statusOverlay)
        statusText = findViewById(R.id.statusText)
        disconnectButton = findViewById(R.id.disconnectButton)
        loadingProgress = findViewById(R.id.loadingProgress)
        waitingGroup = findViewById(R.id.waitingGroup)
        viewOnlyChip = findViewById(R.id.viewOnlyChip)
        pairingOverlay = findViewById(R.id.pairingOverlay)
        pairingHostText = findViewById(R.id.pairingHostText)
        pairingCodeText = findViewById(R.id.pairingCodeText)
        pairingHintText = findViewById(R.id.pairingHintText)
        pairingCountdownText = findViewById(R.id.pairingCountdownText)
        pairingCancelButton = findViewById(R.id.pairingCancelButton)

        updateViewOnlyChip(true)

        disconnectButton.setOnClickListener {
            finish()
        }
        pairingCancelButton.setOnClickListener {
            finish()
        }

        touchHandler = TouchHandler()
        videoSurface.holder.addCallback(object : SurfaceHolder.Callback {
            override fun surfaceCreated(holder: SurfaceHolder) {
                surfaceGeneration += 1
            }

            override fun surfaceChanged(
                holder: SurfaceHolder,
                format: Int,
                width: Int,
                height: Int
            ) {
                surfaceWidth = width
                surfaceHeight = height
                bindDecoderIfReady()
            }

            override fun surfaceDestroyed(holder: SurfaceHolder) {
                surfaceWidth = 0
                surfaceHeight = 0
                videoDecoder?.release()
                videoDecoder = null
            }
        })

        val root = findViewById<View>(R.id.displayRoot)
        root.setOnTouchListener { _, event ->
            handleTouch(event)
            true
        }
        root.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            if (videoWidth > 0) applyFit()
        }
    }

    private fun startStreaming() {
        lifecycleScope.launch {
            try {
                // Production path on IO: Keystore ensureKey stays off the main thread.
                val client = withContext(Dispatchers.IO) {
                    NetworkClients.production(host, this@DisplayActivity)
                }
                networkClient = client

                val hello = withContext(Dispatchers.IO) { helloForThisDisplay() }
                client.connect(
                    hello = hello,
                    onConfigured = { config ->
                        runOnUiThread {
                            videoWidth = config.widthPx
                            videoHeight = config.heightPx
                            waitingGroup.visibility = View.GONE
                            statusText.text = getString(R.string.connected)
                            applyFit()
                        }
                    },
                    onVideoFrame = { videoData ->
                        videoDecoder?.decode(videoData)
                    },
                    onPairingUi = { ui ->
                        runOnUiThread { applyPairingUi(ui) }
                    }
                )

                runOnUiThread {
                    Toast.makeText(
                        this@DisplayActivity,
                        "Disconnected from Mac",
                        Toast.LENGTH_SHORT
                    ).show()
                    finish()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                runOnUiThread {
                    waitingGroup.visibility = View.GONE
                    pairingOverlay.visibility = View.GONE
                    Toast.makeText(
                        this@DisplayActivity,
                        "Streaming failed: ${e.message}",
                        Toast.LENGTH_LONG
                    ).show()
                    finish()
                }
            }
        }
    }

    private fun applyPairingUi(ui: PairingUiState) {
        when (ui.state) {
            ClientAuthState.Code -> {
                pairingOverlay.visibility = View.VISIBLE
                pairingHostText.text = ui.hostName.ifEmpty { ui.hostAddress }
                pairingCodeText.text = ui.sasFormatted
                pairingHintText.setText(R.string.pairing_enter_code)
                startPairingCountdown(ui.secondsLeft)
            }
            ClientAuthState.WaitingForMac, ClientAuthState.Connecting -> {
                stopPairingCountdown()
                pairingOverlay.visibility = View.VISIBLE
                pairingHostText.text = ui.hostName.ifEmpty { ui.hostAddress }
                pairingCodeText.text = "······"
                pairingHintText.setText(R.string.pairing_waiting)
                pairingCountdownText.text = ""
            }
            ClientAuthState.Approved -> {
                stopPairingCountdown()
                pairingOverlay.visibility = View.GONE
                viewOnly = ui.permission == DevicePermission.VIEW_ONLY ||
                    ui.showViewOnlyChip
                updateViewOnlyChip(viewOnly)
            }
            ClientAuthState.Declined,
            ClientAuthState.Expired,
            ClientAuthState.TooManyAttempts,
            ClientAuthState.Failed -> {
                stopPairingCountdown()
                pairingOverlay.visibility = View.GONE
                if (ui.message.isNotEmpty()) {
                    Toast.makeText(this, ui.message, Toast.LENGTH_LONG).show()
                }
            }
        }
        if (ui.state == ClientAuthState.Approved || ui.showViewOnlyChip) {
            viewOnly = ui.permission == DevicePermission.VIEW_ONLY ||
                ui.showViewOnlyChip
            updateViewOnlyChip(viewOnly)
        }
    }

    /** Tick the SAS countdown from [secondsLeft] so the UI updates every second. */
    private fun startPairingCountdown(secondsLeft: Int) {
        pairingCountdownJob?.cancel()
        if (secondsLeft <= 0) {
            pairingCountdownText.text = ""
            return
        }
        pairingDeadlineElapsedMs =
            SystemClock.elapsedRealtime() + secondsLeft * 1000L
        pairingCountdownText.text = "${secondsLeft}s"
        pairingCountdownJob = lifecycleScope.launch {
            while (isActive) {
                val remaining =
                    ((pairingDeadlineElapsedMs - SystemClock.elapsedRealtime()) / 1000L)
                        .toInt()
                if (remaining <= 0) {
                    pairingCountdownText.text = "0s"
                    break
                }
                pairingCountdownText.text = "${remaining}s"
                delay(1_000)
            }
        }
    }

    private fun stopPairingCountdown() {
        pairingCountdownJob?.cancel()
        pairingCountdownJob = null
        pairingCountdownText.text = ""
    }

    private fun updateViewOnlyChip(show: Boolean) {
        viewOnly = show
        viewOnlyChip.visibility = if (show) View.VISIBLE else View.GONE
    }

    private fun helloForThisDisplay(): HelloMessage {
        val metrics: DisplayMetrics = resources.displayMetrics
        return HelloMessage(
            version = 2,
            widthPx = metrics.widthPixels,
            heightPx = metrics.heightPixels,
            densityDpi = metrics.densityDpi,
            profiles = AvcCapabilities.decoderProfiles()
        )
    }

    private fun applyFit() {
        val root = findViewById<View>(R.id.displayRoot)
        if (root.width <= 0 || videoWidth <= 0) return
        val next = VideoLayout.fit(root.width, root.height, videoWidth, videoHeight)
        fitted = next
        val placeChanged = next != appliedFit
        appliedFit = next
        decoderAttach.onConfig(next)
        if (placeChanged) {
            val params = videoSurface.layoutParams as FrameLayout.LayoutParams
            params.width = next.width
            params.height = next.height
            params.gravity = Gravity.START or Gravity.TOP
            params.leftMargin = next.left
            params.topMargin = next.top
            videoSurface.layoutParams = params
        }
        bindDecoderIfReady()
    }

    private fun bindDecoderIfReady() {
        val holder = videoSurface.holder
        if (!holder.surface.isValid) return
        if (!decoderAttach.onSurface(surfaceGeneration, surfaceWidth, surfaceHeight)) return
        videoDecoder?.release()
        val decoder = VideoDecoder(holder.surface)
        decoder.prepare(videoWidth, videoHeight)
        videoDecoder = decoder
    }

    private fun handleTouch(event: MotionEvent) {
        if (event.pointerCount >= 3 && event.actionMasked == MotionEvent.ACTION_POINTER_DOWN) {
            toggleOverlay()
            return
        }
        if (viewOnly) {
            if (event.actionMasked == MotionEvent.ACTION_DOWN) {
                Toast.makeText(this, R.string.view_only_hint, Toast.LENGTH_SHORT).show()
            }
            return
        }
        val point = VideoLayout.normalized(event.x, event.y, fitted) ?: return
        val x = point.first
        val y = point.second

        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                touchHandler?.handleDown(x, y)
            }
            MotionEvent.ACTION_MOVE -> {
                if (event.pointerCount == 1) {
                    touchHandler?.handleMove(x, y)
                } else if (event.pointerCount == 2) {
                    val other = VideoLayout.normalized(event.getX(1), event.getY(1), fitted)
                    touchHandler?.handleScroll(((y + (other?.second ?: y)) / 2))
                }
            }
            MotionEvent.ACTION_UP -> {
                touchHandler?.handleUp(x, y)
            }
        }

        touchHandler?.currentEvent?.let { enqueueTouch(it) }
    }

    private fun enqueueTouch(event: TouchEvent) {
        val start = synchronized(touchLock) {
            touchCoalescer.add(event)
            if (touchDraining) {
                false
            } else {
                touchDraining = true
                true
            }
        }
        if (!start) return
        lifecycleScope.launch(Dispatchers.IO) {
            while (true) {
                val batch = synchronized(touchLock) { touchCoalescer.drain() }
                if (batch.isEmpty()) {
                    synchronized(touchLock) {
                        if (touchCoalescer.isEmpty()) {
                            touchDraining = false
                            return@launch
                        }
                    }
                    continue
                }
                for (next in batch) {
                    networkClient?.writeTouch(next)
                }
            }
        }
    }

    private fun toggleOverlay() {
        statusOverlay.visibility = if (statusOverlay.visibility == View.VISIBLE) {
            View.GONE
        } else {
            View.VISIBLE
        }
    }

    private fun hideSystemUI() {
        window.decorView.systemUiVisibility = (
            View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                or View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                or View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                or View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                or View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                or View.SYSTEM_UI_FLAG_FULLSCREEN
            )
    }

    override fun onStop() {
        super.onStop()
        if (ReceiverExitPolicy.shouldCloseSocket(
                isFinishing = isFinishing,
                isDestroyed = false,
                isChangingConfigurations = isChangingConfigurations
            )
        ) {
            networkClient?.disconnect()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (ReceiverExitPolicy.shouldCloseSocket(
                isFinishing = isFinishing,
                isDestroyed = true,
                isChangingConfigurations = isChangingConfigurations
            )
        ) {
            networkClient?.disconnect()
        }
        videoDecoder?.release()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            hideSystemUI()
        }
    }
}
