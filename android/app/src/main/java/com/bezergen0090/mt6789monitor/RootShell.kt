package com.bezergen0090.mt6789monitor

import java.io.File
import java.util.concurrent.TimeUnit

object RootShell {

    data class Result(val code: Int, val output: String) {
        val ok: Boolean get() = code == 0
    }

    fun suBinary(): String {
        for (path in listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/data/adb/ksu/bin/su",
            "/debug_ramdisk/su",
            "/sbin/su",
        )) {
            if (File(path).exists()) return path
        }
        return "su"
    }

    fun run(command: String, timeoutSeconds: Long = 30): Result {
        val su = suBinary()
        return try {
            val process = ProcessBuilder(su, "-c", command)
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().readText()
            val done = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!done) {
                process.destroyForcibly()
                Result(124, output + "\ntimeout")
            } else {
                Result(process.exitValue(), output)
            }
        } catch (t: Throwable) {
            Result(1, t.message ?: t.javaClass.simpleName)
        }
    }

    fun start(command: String): Process {
        val su = suBinary()
        return ProcessBuilder(su, "-c", command)
            .redirectErrorStream(true)
            .start()
    }
}
