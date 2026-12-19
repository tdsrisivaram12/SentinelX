package com.sentinelx.sync

import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ConcurrentHashMap

data class AndroidTelemetryEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val correlationId: String? = null,
    val deviceId: String,
    val eventType: String, // ANDROID_APK_DOWNLOAD | ANDROID_PKG_INSTALL | ANDROID_PKG_UPDATE | ANDROID_PRIVILEGED_SERVICE
    val timestampUtc: String = Instant.now().toString(),
    val severity: String = "INFO",
    val payloadJson: String
)

/**
 * Person 5 Android Telemetry Client (Areas E & G):
 * - Emits strictly distinct ANDROID_APK_DOWNLOAD vs ANDROID_PKG_INSTALL vs ANDROID_PKG_UPDATE events.
 * - Includes persistent local JSONL offline queue, event_id deduplication, and retry backoff.
 * - Uses standard HttpURLConnection (zero extra dependencies, no TLS MITM).
 */
class AndroidTelemetryClient(
    private val backendBaseUrl: String = "http://10.0.2.2:8001",
    private val deviceId: String = "android-device-local",
    private val queueFile: File? = null,
    private val accessTokenProvider: () -> String? = { null }
) {
    private val queue = CopyOnWriteArrayList<AndroidTelemetryEvent>()
    private val seenEventIds = ConcurrentHashMap.newKeySet<String>()

    init {
        loadQueueFromDisk()
    }

    fun emitApkDownload(
        fileName: String,
        sha256Hex: String,
        packageName: String?,
        riskTier: String,
        correlationId: String? = null
    ): AndroidTelemetryEvent {
        val payload = """{"fileName":${jsonStr(fileName)},"sha256Hex":${jsonStr(sha256Hex)},"packageName":${jsonNullable(packageName)},"riskTier":${jsonStr(riskTier)},"confirmedInstalled":false}"""
        val ev = AndroidTelemetryEvent(
            correlationId = correlationId ?: packageName?.let { "corr-android-$it" },
            deviceId = deviceId,
            eventType = "ANDROID_APK_DOWNLOAD",
            severity = "MEDIUM",
            payloadJson = payload
        )
        enqueue(ev)
        return ev
    }

    fun emitPackageInstallOrUpdate(
        packageName: String,
        versionName: String?,
        longVersionCode: Long,
        isUpdate: Boolean,
        requestedPermissions: List<String>,
        riskyPermissions: List<String>,
        correlationId: String? = null
    ): AndroidTelemetryEvent {
        val permsJson = requestedPermissions.joinToString(",", "[", "]") { jsonStr(it) }
        val riskyJson = riskyPermissions.joinToString(",", "[", "]") { jsonStr(it) }
        val payload = """{"packageName":${jsonStr(packageName)},"versionName":${jsonNullable(versionName)},"versionCode":$longVersionCode,"isUpdate":$isUpdate,"confirmedInstalled":true,"requestedPermissions":$permsJson,"riskyPermissions":$riskyJson}"""
        val ev = AndroidTelemetryEvent(
            correlationId = correlationId ?: "corr-android-$packageName",
            deviceId = deviceId,
            eventType = if (isUpdate) "ANDROID_PKG_UPDATE" else "ANDROID_PKG_INSTALL",
            severity = if (riskyPermissions.isNotEmpty()) "HIGH" else "INFO",
            payloadJson = payload
        )
        enqueue(ev)
        return ev
    }

    fun emitPrivilegedServiceAlert(
        packageName: String,
        serviceKind: String,
        warning: String
    ): AndroidTelemetryEvent {
        val payload = """{"packageName":${jsonStr(packageName)},"serviceKind":${jsonStr(serviceKind)},"warning":${jsonStr(warning)}}"""
        val ev = AndroidTelemetryEvent(
            correlationId = "corr-android-$packageName",
            deviceId = deviceId,
            eventType = "ANDROID_PRIVILEGED_SERVICE",
            severity = "HIGH",
            payloadJson = payload
        )
        enqueue(ev)
        return ev
    }

    fun enqueue(event: AndroidTelemetryEvent): Boolean {
        if (!seenEventIds.add(event.eventId)) return false
        queue.add(event)
        persistQueueToDisk()
        return true
    }

    fun pendingCount(): Int = queue.size

    /**
     * Flushes queued events to POST /monitoring/events/batch with bounded retry backoff.
     */
    fun flushBatchSync(maxRetries: Int = 3): Boolean {
        if (queue.isEmpty()) return true
        val snapshot = queue.toList()
        val body = buildBatchJson(snapshot)

        var delayMs = 250L
        for (attempt in 1..maxRetries) {
            val ok = runCatching {
                val conn = (URL("${backendBaseUrl.trimEnd('/')}/monitoring/events/batch").openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 4000
                    readTimeout = 4000
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                    accessTokenProvider()?.let { setRequestProperty("Authorization", "Bearer $it") }
                }
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
                val code = conn.responseCode
                conn.disconnect()
                code in 200..299
            }.getOrDefault(false)

            if (ok) {
                queue.removeAll(snapshot.toSet())
                persistQueueToDisk()
                return true
            }
            if (attempt < maxRetries) {
                runCatching { Thread.sleep(delayMs) }
                delayMs *= 2
            }
        }
        return false
    }

    fun verifyAccountPassword(password: String): Boolean {
        val token = accessTokenProvider() ?: return false
        return runCatching {
            val conn = (URL("${backendBaseUrl.trimEnd('/')}/auth/verify-password").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 4000
                readTimeout = 4000
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("Authorization", "Bearer $token")
            }
            val payload = """{"password":${jsonStr(password)}}"""
            conn.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            conn.disconnect()
            code == 200
        }.getOrDefault(false)
    }

    private fun buildBatchJson(events: List<AndroidTelemetryEvent>): String {
        val items = events.joinToString(",") { ev ->
            """{"event_id":${jsonStr(ev.eventId)},"correlation_id":${jsonNullable(ev.correlationId)},"device_id":${jsonStr(ev.deviceId)},"source":"ANDROID_AGENT","event_type":${jsonStr(ev.eventType)},"timestamp_utc":${jsonStr(ev.timestampUtc)},"severity":${jsonStr(ev.severity)},"payload":${ev.payloadJson}}"""
        }
        return """{"events":[$items]}"""
    }

    private fun persistQueueToDisk() {
        val file = queueFile ?: return
        runCatching {
            file.parentFile?.mkdirs()
            val lines = queue.joinToString("\n") { ev ->
                listOf(ev.eventId, ev.correlationId.orEmpty(), ev.deviceId, ev.eventType, ev.timestampUtc, ev.severity, ev.payloadJson)
                    .joinToString("\t")
            }
            file.writeText(lines, Charsets.UTF_8)
        }
    }

    private fun loadQueueFromDisk() {
        val file = queueFile ?: return
        if (!file.exists()) return
        runCatching {
            file.readLines(Charsets.UTF_8).forEach { line ->
                val parts = line.split("\t", limit = 7)
                if (parts.size == 7 && seenEventIds.add(parts[0])) {
                    queue.add(
                        AndroidTelemetryEvent(
                            eventId = parts[0],
                            correlationId = parts[1].ifBlank { null },
                            deviceId = parts[2],
                            eventType = parts[3],
                            timestampUtc = parts[4],
                            severity = parts[5],
                            payloadJson = parts[6]
                        )
                    )
                }
            }
        }
    }

    companion object {
        private fun jsonStr(value: String): String {
            val escaped = value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
            return "\"$escaped\""
        }

        private fun jsonNullable(value: String?): String = if (value == null) "null" else jsonStr(value)
    }
}
