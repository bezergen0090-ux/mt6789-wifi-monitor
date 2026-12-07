package com.bezergen0090.mt6789monitor

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import com.bezergen0090.mt6789monitor.databinding.ActivityMainBinding
import java.io.File
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val io = Executors.newCachedThreadPool()
    private var captureProcess: Process? = null
    @Volatile private var capturing = false
    private var rootOk = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        binding.btnStart.setOnClickListener { startCapture() }
        binding.btnStop.setOnClickListener { stopCapture() }
        binding.btnExtract.setOnClickListener { extractDump() }
        binding.btnShare22000.setOnClickListener {
            share("monx4_cap.22000", "application/octet-stream")
        }
        binding.btnSharePcap.setOnClickListener {
            share("monx4_cap.eapol.pcap", "application/vnd.tcpdump.pcap")
        }
        binding.btnShareDump.setOnClickListener {
            share("monx4_cap.bin", "application/octet-stream")
        }
        binding.btnDiag.setOnClickListener { runDiagnostics(true) }

        updateButtons()
        checkRoot()
    }

    override fun onDestroy() {
        super.onDestroy()
        io.shutdown()
    }

    private fun checkRoot() {
        io.execute {
            val who = RootShell.run("export PATH=/system/bin:/system/xbin:\$PATH; id")
            val kernel = RootShell.run("export PATH=/system/bin:/system/xbin:\$PATH; uname -a")
            val ver = RootShell.run("export PATH=/system/bin:/system/xbin:\$PATH; cat /proc/version 2>/dev/null")
            runOnUiThread {
                rootOk = who.ok && who.output.contains("uid=0")
                val k = kernel.output.trim().ifEmpty { ver.output.trim() }
                val compat = when {
                    k.contains("5.10.209-android12-9-00019-g4ea09a298bb4") -> "target match (5.10.209 android12-9)"
                    k.contains("5.10.") -> "5.10 kernel (needs matching 5.10 build; 6.12 prebuilts will NOT load)"
                    k.contains("6.12.") -> "6.12 kernel (repo prebuilt target)"
                    else -> "unknown kernel target"
                }
                binding.tvStatus.text = if (rootOk) {
                    "root: OK\nkernel: $k\ncompat: $compat"
                } else {
                    getString(R.string.root_fail) + "\n" + who.output.trim()
                }
                appendLog("compat: $compat")
                updateButtons()
            }
        }
    }

    private fun startCapture() {
        if (capturing) return
        val seconds = (binding.etSeconds.text.toString().toIntOrNull() ?: 180).coerceIn(10, 3600)
        binding.etSeconds.setText(seconds.toString())
        val ssid = binding.etSsid.text.toString().trim().ifEmpty { null }
        val allowRfcr = binding.cbAllowRfcr.isChecked

        capturing = true
        binding.tvSummary.text = ""
        binding.tvLog.text = ""
        appendLog("deploying modules…")
        updateButtons()

        io.execute {
            var captureOk = false
            try {
                val deploy = deploy()
                if (deploy.output.isNotBlank()) appendLog(deploy.output.trim())
                if (!deploy.ok) {
                    appendLog("deploy failed:\n" + deploy.output.trim())
                    return@execute
                }
                appendLog("starting capture for ${seconds}s")
                val cmd = "export PATH=/system/bin:/system/xbin:\$PATH; " +
                    "ALLOW_RFCR_WRITE=${if (allowRfcr) 1 else 0} " +
                    "sh /data/local/tmp/handshake_capture.sh $seconds wlan0"
                val process = RootShell.start(cmd)
                captureProcess = process
                process.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line -> appendLog(line) }
                }
                val exit = process.waitFor()
                appendLog("capture exited: $exit")
                captureOk = exit == 0

                val dump = File(filesDir, "monx4_cap.bin")
                val copy = RootShell.run("cp /data/local/tmp/monx4_cap.bin '${dump.absolutePath}'")
                if (!copy.ok) {
                    appendLog("copy dump failed: " + copy.output.trim())
                } else if (dump.length() > 0) {
                    appendLog("dump: ${dump.length()} bytes")
                    extractFile(dump, ssid)
                } else {
                    appendLog("no dump captured")
                }
            } catch (t: Throwable) {
                appendLog("error: ${t.message ?: t.javaClass.simpleName}")
            } finally {
                captureProcess = null
                runOnUiThread {
                    capturing = false
                    updateButtons()
                    if (!captureOk) runDiagnostics(true)
                }
            }
        }
    }

    private fun stopCapture() {
        if (!capturing) return
        appendLog("stopping…")
        io.execute {
            val cmd = "export PATH=/system/bin:/system/xbin:\$PATH; " +
                "p=\$(cat /data/local/tmp/monx_capture.pid 2>/dev/null); " +
                "[ -n \"\$p\" ] && kill -TERM \$p; " +
                "rm -f /data/local/tmp/monx_capture.pid"
            val result = RootShell.run(cmd)
            appendLog("stop: " + result.output.trim().ifEmpty { "ok" })
        }
    }

    private fun runDiagnostics(autoShare: Boolean) {
        if (capturing) return
        val appLog = binding.tvLog.text.toString()
        binding.btnDiag.isEnabled = false
        appendLog("collecting diagnostics…")
        io.execute {
            val cmd = "export PATH=/system/bin:/system/xbin:/vendor/bin:\$PATH; " +
                "echo '== uname =='; uname -a; " +
                "echo '== version =='; cat /proc/version; " +
                "echo '== page =='; getconf PAGE_SIZE 2>/dev/null; " +
                "echo '== props =='; getprop ro.product.model; getprop ro.build.display.id; getprop ro.build.version.release; " +
                "echo '== config =='; (zcat /proc/config.gz 2>/dev/null || gzip -dc /proc/config.gz 2>/dev/null) | " +
                "grep -E 'CONFIG_MODVERSIONS|CONFIG_MODULE_UNLOAD|CONFIG_PREEMPT=|CONFIG_MODULE_SIG|CONFIG_ARM64_(4K|16K|64K)_PAGES|CONFIG_CFI|CONFIG_KCFI'; " +
                "echo '== deployed =='; ls -l /data/local/tmp/monx.ko /data/local/tmp/monx4.ko /data/local/tmp/handshake_capture.sh 2>&1; " +
                "sha256sum /data/local/tmp/monx.ko /data/local/tmp/monx4.ko 2>&1; " +
                "echo '== custom =='; ls -l /sdcard/Download/mt6789-monitor/ 2>&1; " +
                "sha256sum /sdcard/Download/mt6789-monitor/*.ko 2>&1; " +
                "echo '== loaded =='; cat /proc/modules | grep -E 'monx' 2>/dev/null; " +
                "echo '== dmesg =='; dmesg | tail -300"
            val result = RootShell.run(cmd, timeoutSeconds = 60)
            val text = buildString {
                append("MT6789 Monitor diagnostics\n\n")
                append("app log:\n").append(appLog).append("\n\n")
                append("root exit: ").append(result.code).append("\n\n")
                append("command output:\n").append(result.output)
            }
            val file = File(filesDir, "mt6789-diagnostics.txt")
            file.writeText(text)
            runOnUiThread {
                appendLog("diagnostics: ${file.length()} bytes (exit ${result.code})")
                binding.btnDiag.isEnabled = true
                if (autoShare) share("mt6789-diagnostics.txt", "text/plain")
            }
        }
    }

    private fun deploy(): RootShell.Result {
        val dir = File(filesDir, "deploy")
        if (!dir.exists()) dir.mkdirs()
        val names = listOf("monx.ko", "monx4.ko", "handshake_capture.sh")
        for (name in names) {
            assets.open(name).use { input ->
                File(dir, name).outputStream().use { out -> input.copyTo(out) }
            }
        }
        val custom = "/sdcard/Download/mt6789-monitor"
        val cmd = buildString {
            append("mkdir -p /data/local/tmp; ")
            for (name in names) {
                val bundled = File(dir, name).absolutePath
                append("if [ -f $custom/$name ]; then ")
                append("echo 'custom: $name'; ")
                append("cp $custom/$name /data/local/tmp/$name 2>/dev/null || ")
                append("{ echo 'custom copy failed: $name'; cp '$bundled' /data/local/tmp/$name; }; ")
                append("else echo 'bundled: $name'; cp '$bundled' /data/local/tmp/$name; fi; ")
            }
            append("chmod 644 /data/local/tmp/monx.ko /data/local/tmp/monx4.ko; ")
            append("chmod 755 /data/local/tmp/handshake_capture.sh; ")
            append("echo '== deployed =='; ")
            append("ls -l /data/local/tmp/monx.ko /data/local/tmp/monx4.ko /data/local/tmp/handshake_capture.sh; ")
            append("sha256sum /data/local/tmp/monx.ko /data/local/tmp/monx4.ko; ")
            append("dmesg -c >/dev/null 2>&1; true")
        }
        return RootShell.run(cmd)
    }

    private fun extractDump() {
        if (capturing) return
        val ssid = binding.etSsid.text.toString().trim().ifEmpty { null }
        io.execute {
            val dump = File(filesDir, "monx4_cap.bin")
            if (!dump.exists() || dump.length() == 0L) {
                val copy = RootShell.run("cp /data/local/tmp/monx4_cap.bin '${dump.absolutePath}'")
                if (!copy.ok || !dump.exists() || dump.length() == 0L) {
                    appendLog("no dump: " + copy.output.trim())
                    runOnUiThread { updateButtons() }
                    return@execute
                }
            }
            extractFile(dump, ssid)
        }
    }

    private fun extractFile(dump: File, ssid: String?) {
        try {
            val raw = dump.readBytes()
            val result = EapolExtractor.extract(raw, ssid?.toByteArray(Charsets.UTF_8))
            val hashText = if (result.lines.isEmpty()) "" else result.lines.joinToString("\n") + "\n"
            File(filesDir, "monx4_cap.22000").writeText(hashText)
            File(filesDir, "monx4_cap.eapol.pcap").writeBytes(result.pcap)

            val summary = buildString {
                append("frames: ${result.capturedFrames}  keys: ${result.keyCount}  APs: ${result.apCount}\n")
                append("PMKID: ${result.pmkids}  handshake: ${result.handshakes}")
                if (result.skippedNoSsid > 0) append("  (no SSID: ${result.skippedNoSsid})")
                append("\n\n")
                if (result.lines.isEmpty()) {
                    append("Nothing crackable found.\n")
                    append("Stay associated on 2.4 GHz, have another client reconnect, ")
                    append("or set the SSID override.")
                } else {
                    append(result.lines.joinToString("\n"))
                    append("\n\nCopy the .22000 to a PC and run hashcat -m 22000.")
                }
            }
            runOnUiThread {
                binding.tvSummary.text = summary
                updateButtons()
            }
        } catch (t: Throwable) {
            appendLog("extract failed: ${t.message ?: t.javaClass.simpleName}")
            runOnUiThread { updateButtons() }
        }
    }

    private fun share(name: String, mime: String) {
        val file = File(filesDir, name)
        if (!file.exists() || file.length() == 0L) {
            Toast.makeText(this, "$name not found — run capture/extract first", Toast.LENGTH_SHORT).show()
            return
        }
        val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        startActivity(Intent.createChooser(intent, "Share $name"))
    }

    private fun appendLog(line: String) {
        runOnUiThread {
            binding.tvLog.append(if (binding.tvLog.text.isEmpty()) line else "\n$line")
            binding.scroll.post { binding.scroll.fullScroll(View.FOCUS_DOWN) }
        }
    }

    private fun updateButtons() {
        binding.btnStart.isEnabled = rootOk && !capturing
        binding.btnStop.isEnabled = capturing
        binding.btnExtract.isEnabled = !capturing
        binding.btnDiag.isEnabled = !capturing
        binding.btnShare22000.isEnabled = hasFile("monx4_cap.22000")
        binding.btnSharePcap.isEnabled = hasFile("monx4_cap.eapol.pcap")
        binding.btnShareDump.isEnabled = hasFile("monx4_cap.bin")
        binding.progressBar.visibility = if (capturing) View.VISIBLE else View.GONE
    }

    private fun hasFile(name: String): Boolean {
        val file = File(filesDir, name)
        return file.exists() && file.length() > 0
    }
}
