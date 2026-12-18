package com.xinvexo.telrio

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.media.AudioManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * The call page, in a window of its own: the one window of the app that the system shows
 * above a locked screen, as the manifest says of it and of no other. What else the app has
 * (texts, the history, the settings) is `MainActivity`'s, which a locked screen stays in
 * front of: whoever holds a locked phone that rings has the call, and nothing more.
 */
class CallActivity : ComponentActivity() {
    private val store by lazy { TelrioStore.get(applicationContext) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        store.useLanguage(getString(R.string.language))
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        volumeControlStream = AudioManager.STREAM_VOICE_CALL
        if (savedInstanceState == null) answer(intent)
        // The page is of a call of this client's, and goes with the last of them, seen or not.
        lifecycleScope.launch {
            snapshotFlow { store.state.calls.stage }.first { it == null }
            finish()
        }
        setContent {
            TelrioTheme {
                // The page keeps the call it was last of while the window goes.
                val stage = store.state.calls.stage
                var last by remember { mutableStateOf(stage) }
                if (stage != null) SideEffect { last = stage }
                val call = stage ?: last
                Scaffold { padding ->
                    Column(Modifier.fillMaxSize().padding(padding)) {
                        BackHandler(onBack = ::minimize)
                        if (call != null) InCall(store, call, ::minimize)
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        answer(intent)
    }

    override fun onStart() {
        super.onStart()
        store.callShown(true)
    }

    override fun onStop() {
        if (!isChangingConfigurations) store.callShown(false)
        super.onStop()
    }

    /** Answers the call the intent names, if it names one: the notification's button was tapped. */
    private fun answer(intent: Intent) {
        val device = intent.getStringExtra(EXTRA_ANSWER_DEVICE).orEmpty()
        val call = intent.getStringExtra(EXTRA_ANSWER_CALL).orEmpty()
        if (device.isNotEmpty() && call.isNotEmpty()) store.client.answer(device, call)
    }

    /**
     * Leaves the call page for the app's pages, the call going on. A locked screen stands
     * before them: the system asks for it to be unlocked, and the call page stays up if it
     * is not.
     */
    private fun minimize() {
        val pages = {
            startActivity(Intent(this, MainActivity::class.java))
            finish()
        }
        getSystemService(KeyguardManager::class.java).requestDismissKeyguard(
            this,
            object : KeyguardManager.KeyguardDismissCallback() {
                override fun onDismissSucceeded() = pages()

                /** There was no locked screen to take away. */
                override fun onDismissError() = pages()
            },
        )
    }

    internal companion object {
        private const val EXTRA_ANSWER_DEVICE = "answer_device"
        private const val EXTRA_ANSWER_CALL = "answer_call"

        /**
         * The way to the call page from anywhere: the page that is up already rather than a
         * second one, in front of the app's pages if they are there. With `answer` (a node
         * and a call on it) the call is answered on the way.
         */
        fun intent(context: Context, answer: Pair<String, String>? = null): Intent =
            Intent(context, CallActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
                .apply {
                    val (device, call) = answer ?: return@apply
                    putExtra(EXTRA_ANSWER_DEVICE, device)
                    putExtra(EXTRA_ANSWER_CALL, call)
                }
    }
}
