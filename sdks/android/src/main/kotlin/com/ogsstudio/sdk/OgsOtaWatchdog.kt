package com.ogsstudio.sdk

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

enum class OgsOtaWatchdogState {
    IDLE,
    AWAITING_READY,
    READY,
    ROLLED_BACK
}

data class OgsOtaPendingMarker @JvmOverloads constructor(
    val pendingReleaseId: String,
    val pendingVersion: String,
    val lastKnownGoodReleaseId: String,
    val lastKnownGoodVersion: String,
    val bootAttempts: Int,
    val appliedAtMs: Long,
    val tenantId: String? = null,
    val appId: String? = null,
    val platform: String? = null,
    val channel: String? = null,
    val bundleType: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("pending_release_id", pendingReleaseId)
        put("pending_version", pendingVersion)
        put("last_known_good_release_id", lastKnownGoodReleaseId)
        put("last_known_good_version", lastKnownGoodVersion)
        put("boot_attempts", bootAttempts)
        put("applied_at_ms", appliedAtMs)
        put("started_at_ms", appliedAtMs)
        tenantId?.let { put("tenant_id", it) }
        appId?.let { put("app_id", it) }
        platform?.let { put("platform", it) }
        channel?.let { put("channel", it) }
        bundleType?.let { put("bundle_type", it) }
    }

    companion object {
        @JvmStatic
        fun fromJson(obj: JSONObject): OgsOtaPendingMarker = OgsOtaPendingMarker(
            pendingReleaseId = obj.optSafeString("pending_release_id", ""),
            pendingVersion = obj.getString("pending_version"),
            lastKnownGoodReleaseId = obj.optSafeString("last_known_good_release_id", ""),
            lastKnownGoodVersion = obj.getString("last_known_good_version"),
            bootAttempts = if (obj.has("boot_attempts") && !obj.isNull("boot_attempts")) {
                obj.getInt("boot_attempts")
            } else {
                1
            },
            appliedAtMs = if (obj.has("applied_at_ms") && !obj.isNull("applied_at_ms")) {
                obj.getLong("applied_at_ms")
            } else {
                obj.optLong("started_at_ms", 0L)
            },
            tenantId = obj.optNullableString("tenant_id"),
            appId = obj.optNullableString("app_id"),
            platform = obj.optNullableString("platform"),
            channel = obj.optNullableString("channel"),
            bundleType = obj.optNullableString("bundle_type")
        )
    }
}

data class OgsOtaRollbackEvent @JvmOverloads constructor(
    val fromVersion: String,
    val toVersion: String,
    val reason: String,
    val elapsedMs: Long,
    val fromReleaseId: String? = null,
    val toReleaseId: String? = null,
    val marker: OgsOtaPendingMarker? = null
)

data class OgsOtaReadyResult @JvmOverloads constructor(
    val confirmedVersion: String,
    val elapsedMs: Long,
    val confirmed: Boolean = true
)

interface OgsOtaStateStore {
    fun get(key: String): String?
    fun put(key: String, value: String)
    fun remove(key: String)
}

class OgsInMemoryOtaStateStore : OgsOtaStateStore {
    private val store = ConcurrentHashMap<String, String>()
    override fun get(key: String): String? = store[key]
    override fun put(key: String, value: String) {
        store[key] = value
    }
    override fun remove(key: String) {
        store.remove(key)
    }
}

/**
 * Crash-surviving Android SharedPreferences-backed OTA state store.
 * Uses synchronous commit() so pending boot markers are flushed to disk BEFORE apply() executes.
 */
class SharedPreferencesOtaStateStore(
    private val prefs: SharedPreferences
) : OgsOtaStateStore {
    @JvmOverloads
    constructor(
        context: Context,
        prefsName: String = DEFAULT_PREFS_NAME
    ) : this(
        (context.applicationContext ?: context).getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    )

    override fun get(key: String): String? = prefs.getString(key, null)

    override fun put(key: String, value: String) {
        prefs.edit().putString(key, value).commit()
    }

    override fun remove(key: String) {
        prefs.edit().remove(key).commit()
    }

    companion object {
        const val DEFAULT_PREFS_NAME = "ogs_ota_watchdog_state"
    }
}

/**
 * 10s Crash-Surviving Auto-Rollback Watchdog guarding newly activated OTA bundles until OGSDK.ota.markReady().
 * Persists a pending marker (bootAttempts = 0) BEFORE apply() runs:
 * - Boot 1 after reload/restart (bootAttempts == 0): increments bootAttempts = 1, persists, and re-arms the 10s timer.
 * - Boot 2 after crash before markReady() (bootAttempts >= 1): automatically rolls back to lastKnownGood.
 * - markReady() returns confirmed = false after a rollback has already occurred.
 */
class OgsOtaWatchdog @JvmOverloads constructor(
    val timeoutMs: Long = DEFAULT_TIMEOUT_MS,
    initialVersion: String = "0.0.0",
    internal val stateStore: OgsOtaStateStore = OgsInMemoryOtaStateStore(),
    private val storageKey: String = "ogs_ota_pending_boot",
    private val scheduler: ScheduledExecutorService = createDefaultScheduler(),
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val lock = Any()

    @Volatile
    var state: OgsOtaWatchdogState = OgsOtaWatchdogState.IDLE
        private set

    @Volatile
    var lastKnownGoodVersion: String = initialVersion
        private set

    @Volatile
    var lastKnownGoodReleaseId: String = ""
        private set

    @Volatile
    var activeVersion: String = initialVersion
        private set

    @Volatile
    var activeReleaseId: String = ""
        private set

    private var pendingVersion: String? = null
    private var pendingReleaseId: String? = null
    private var currentMarker: OgsOtaPendingMarker? = null
    private var armedAtMs: Long = 0L
    private var pendingTask: ScheduledFuture<*>? = null

    /**
     * Persists the pending apply marker (bootAttempts = 0) synchronously BEFORE apply() runs.
     */
    @JvmOverloads
    fun recordPendingApply(
        pendingReleaseId: String,
        pendingVersion: String,
        tenantId: String? = null,
        appId: String? = null,
        platform: String? = null,
        channel: String? = null,
        bundleType: String? = null
    ): OgsOtaPendingMarker {
        return synchronized(lock) {
            val now = clockMs()
            val marker = OgsOtaPendingMarker(
                pendingReleaseId = pendingReleaseId,
                pendingVersion = pendingVersion,
                lastKnownGoodReleaseId = lastKnownGoodReleaseId,
                lastKnownGoodVersion = lastKnownGoodVersion,
                bootAttempts = 0,
                appliedAtMs = now,
                tenantId = tenantId,
                appId = appId,
                platform = platform,
                channel = channel,
                bundleType = bundleType
            )
            currentMarker = marker
            stateStore.put(storageKey, marker.toJson().toString())
            marker
        }
    }

    /**
     * Clears a pre-persisted pending marker if apply() threw synchronously before activation.
     */
    fun clearPendingOnApplyFailure() {
        synchronized(lock) {
            pendingTask?.cancel(false)
            pendingTask = null
            pendingVersion = null
            pendingReleaseId = null
            currentMarker = null
            activeVersion = lastKnownGoodVersion
            activeReleaseId = lastKnownGoodReleaseId
            stateStore.remove(storageKey)
        }
    }

    /**
     * Cold-start boot crash recovery:
     * - If bootAttempts == 0: bumps to 1, persists, and re-arms the 10s watchdog timer (returns null).
     * - If bootAttempts >= 1: removes marker, rolls back to lastKnownGood, invokes onRollback, and returns event.
     */
    fun checkBootCrashRecovery(onRollback: (OgsOtaRollbackEvent) -> Unit): OgsOtaRollbackEvent? {
        val raw = stateStore.get(storageKey) ?: return null
        val parsed = try {
            OgsOtaPendingMarker.fromJson(JSONObject(raw))
        } catch (_: Exception) {
            stateStore.remove(storageKey)
            return null
        }

        val rollbackEvent: OgsOtaRollbackEvent? = synchronized(lock) {
            if (parsed.bootAttempts <= 0) {
                val bumped = parsed.copy(bootAttempts = 1)
                stateStore.put(storageKey, bumped.toJson().toString())
                lastKnownGoodVersion = bumped.lastKnownGoodVersion
                lastKnownGoodReleaseId = bumped.lastKnownGoodReleaseId
                pendingVersion = bumped.pendingVersion
                pendingReleaseId = bumped.pendingReleaseId
                activeVersion = bumped.pendingVersion
                activeReleaseId = bumped.pendingReleaseId
                currentMarker = bumped
                state = OgsOtaWatchdogState.AWAITING_READY
                armedAtMs = clockMs()
                scheduleTimerLocked(onRollback)
                null
            } else {
                pendingTask?.cancel(false)
                pendingTask = null
                stateStore.remove(storageKey)
                val elapsed = (clockMs() - parsed.appliedAtMs).coerceAtLeast(0L)
                lastKnownGoodVersion = parsed.lastKnownGoodVersion
                lastKnownGoodReleaseId = parsed.lastKnownGoodReleaseId
                activeVersion = parsed.lastKnownGoodVersion
                activeReleaseId = parsed.lastKnownGoodReleaseId
                pendingVersion = null
                pendingReleaseId = null
                currentMarker = null
                state = OgsOtaWatchdogState.ROLLED_BACK
                OgsOtaRollbackEvent(
                    fromVersion = parsed.pendingVersion,
                    toVersion = parsed.lastKnownGoodVersion,
                    reason = "boot_crash_unconfirmed",
                    elapsedMs = elapsed,
                    fromReleaseId = parsed.pendingReleaseId.ifEmpty { null },
                    toReleaseId = parsed.lastKnownGoodReleaseId.ifEmpty { null },
                    marker = parsed
                )
            }
        }
        if (rollbackEvent != null) {
            onRollback(rollbackEvent)
        }
        return rollbackEvent
    }

    @JvmOverloads
    fun arm(
        newPendingVersion: String,
        newPendingReleaseId: String = "",
        onRollback: (OgsOtaRollbackEvent) -> Unit
    ) {
        synchronized(lock) {
            pendingTask?.cancel(false)
            pendingVersion = newPendingVersion
            pendingReleaseId = newPendingReleaseId
            activeVersion = newPendingVersion
            activeReleaseId = newPendingReleaseId
            state = OgsOtaWatchdogState.AWAITING_READY
            armedAtMs = clockMs()

            val existing = currentMarker
            if (existing == null || existing.pendingVersion != newPendingVersion) {
                val marker = OgsOtaPendingMarker(
                    pendingReleaseId = newPendingReleaseId,
                    pendingVersion = newPendingVersion,
                    lastKnownGoodReleaseId = lastKnownGoodReleaseId,
                    lastKnownGoodVersion = lastKnownGoodVersion,
                    bootAttempts = 0,
                    appliedAtMs = armedAtMs
                )
                currentMarker = marker
                stateStore.put(storageKey, marker.toJson().toString())
            }

            scheduleTimerLocked(onRollback)
        }
    }

    fun markReady(): OgsOtaReadyResult {
        return synchronized(lock) {
            val elapsed = if (armedAtMs > 0L) (clockMs() - armedAtMs).coerceAtLeast(0L) else 0L
            if (state == OgsOtaWatchdogState.ROLLED_BACK) {
                return@synchronized OgsOtaReadyResult(
                    confirmedVersion = activeVersion,
                    elapsedMs = elapsed,
                    confirmed = false
                )
            }
            pendingTask?.cancel(false)
            pendingTask = null
            pendingVersion?.let {
                lastKnownGoodVersion = it
                activeVersion = it
                pendingVersion = null
            }
            pendingReleaseId?.let {
                if (it.isNotEmpty()) {
                    lastKnownGoodReleaseId = it
                    activeReleaseId = it
                }
                pendingReleaseId = null
            }
            currentMarker = null
            state = OgsOtaWatchdogState.READY
            stateStore.remove(storageKey)
            OgsOtaReadyResult(
                confirmedVersion = activeVersion,
                elapsedMs = elapsed,
                confirmed = true
            )
        }
    }

    private fun scheduleTimerLocked(onRollback: (OgsOtaRollbackEvent) -> Unit) {
        pendingTask?.cancel(false)
        pendingTask = scheduler.schedule({
            val rollbackEvent: OgsOtaRollbackEvent? = synchronized(lock) {
                if (state != OgsOtaWatchdogState.AWAITING_READY) {
                    return@synchronized null
                }
                val elapsed = (clockMs() - armedAtMs).coerceAtLeast(0L)
                val failedVer = pendingVersion ?: activeVersion
                val failedRel = pendingReleaseId?.ifEmpty { null }
                val savedMarker = currentMarker
                activeVersion = lastKnownGoodVersion
                activeReleaseId = lastKnownGoodReleaseId
                pendingVersion = null
                pendingReleaseId = null
                currentMarker = null
                state = OgsOtaWatchdogState.ROLLED_BACK
                pendingTask = null
                stateStore.remove(storageKey)
                OgsOtaRollbackEvent(
                    fromVersion = failedVer,
                    toVersion = lastKnownGoodVersion,
                    reason = "watchdog_timeout_mark_ready_missing",
                    elapsedMs = elapsed,
                    fromReleaseId = failedRel,
                    toReleaseId = lastKnownGoodReleaseId.ifEmpty { null },
                    marker = savedMarker
                )
            }
            if (rollbackEvent != null) {
                onRollback(rollbackEvent)
            }
        }, timeoutMs, TimeUnit.MILLISECONDS)
    }

    companion object {
        const val DEFAULT_TIMEOUT_MS = 10_000L

        private fun createDefaultScheduler(): ScheduledExecutorService =
            Executors.newSingleThreadScheduledExecutor { runnable ->
                Thread(runnable, "ogs-ota-watchdog").apply { isDaemon = true }
            }
    }
}
