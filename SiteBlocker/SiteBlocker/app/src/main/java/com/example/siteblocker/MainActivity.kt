package com.example.siteblocker

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.text.InputType
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import java.text.DateFormat
import java.util.Date

class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var hours: EditText

    private fun lockUntil(): Long =
        getSharedPreferences("prefs", MODE_PRIVATE).getLong("lockUntil", 0L)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 120, 48, 48)
        }
        status = TextView(this).apply { textSize = 16f }
        hours = EditText(this).apply {
            hint = "Lock for how many hours? (0 = no lock)"
            inputType = InputType.TYPE_CLASS_NUMBER
        }
        val startBtn = Button(this).apply {
            text = "Start blocking"
            setOnClickListener { onStart() }
        }
        val stopBtn = Button(this).apply {
            text = "Stop blocking"
            setOnClickListener { onStop() }
        }
        layout.addView(status)
        layout.addView(hours)
        layout.addView(startBtn)
        layout.addView(stopBtn)
        setContentView(layout)
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        val until = lockUntil()
        status.text = if (until > System.currentTimeMillis())
            "Locked until " + DateFormat.getDateTimeInstance().format(Date(until))
        else "No lock active"
    }

    private fun onStart() {
        val h = hours.text.toString().toLongOrNull() ?: 0L
        if (h > 0) {
            getSharedPreferences("prefs", MODE_PRIVATE).edit()
                .putLong("lockUntil", System.currentTimeMillis() + h * 3_600_000L).apply()
        }
        val intent = VpnService.prepare(this)
        if (intent != null) startActivityForResult(intent, 1) else startVpn()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1 && resultCode == RESULT_OK) startVpn()
    }

    private fun startVpn() {
        startService(Intent(this, BlockerVpnService::class.java))
        Toast.makeText(this, "Blocking started", Toast.LENGTH_SHORT).show()
        refresh()
    }

    private fun onStop() {
        if (lockUntil() > System.currentTimeMillis()) {
            Toast.makeText(this, "Locked. You can't stop it yet.", Toast.LENGTH_LONG).show()
            return
        }
        startService(Intent(this, BlockerVpnService::class.java).setAction(BlockerVpnService.ACTION_STOP))
        Toast.makeText(this, "Blocking stopped", Toast.LENGTH_SHORT).show()
    }
}
