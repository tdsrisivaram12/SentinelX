package com.sentinelx.schedule

import com.sentinelx.core.ProtectionMode
import java.time.DayOfWeek
import java.time.LocalTime
import java.time.ZonedDateTime

/**
 * User schedule configuration (Section 3):
 * Default 08:00 to 22:00 across all 7 days unless customized by the user.
 */
data class ScheduleConfig(
    val startTime: LocalTime = LocalTime.of(8, 0),
    val endTime: LocalTime = LocalTime.of(22, 0),
    val activeDays: Set<DayOfWeek> = DayOfWeek.entries.toSet()
) {
    init {
        require(activeDays.isNotEmpty()) { "At least one active day must be selected" }
        require(startTime != endTime) { "Start time and end time cannot be identical (use 24/7 mode)" }
    }

    val isOvernightWindow: Boolean
        get() = endTime.isBefore(startTime)
}

enum class ScheduleTransitionType {
    START_SHIELD,
    STOP_SHIELD
}

data class ScheduleDecision(
    val shouldShieldRunNow: Boolean,
    val nextTransitionTime: ZonedDateTime?,
    val nextTransitionType: ScheduleTransitionType?
)

interface ShieldServiceController {
    fun startShieldForegroundService(reason: String)
    fun stopShieldForegroundService(reason: String)
    fun isShieldForegroundServiceRunning(): Boolean
}

interface ExactAlarmScheduler {
    fun scheduleNextTransition(triggerAtEpochMillis: Long, transitionType: ScheduleTransitionType)
    fun cancelScheduledTransitions()
}

/**
 * Deterministic schedule engine (Section 3 & Phase 1 Acceptance Test):
 * - Evaluates 24/7, Scheduled (same-day and overnight windows), Off, and Panic Hold override.
 * - Automatically starts the shield at start time and stops it at end time.
 * - Reconciles seamlessly on BOOT_COMPLETED, TIME_SET, TIMEZONE_CHANGED, and WorkManager ticks.
 */
class ScheduleEngine(
    private val serviceController: ShieldServiceController,
    private val alarmScheduler: ExactAlarmScheduler
) {
    fun evaluateAt(
        now: ZonedDateTime,
        mode: ProtectionMode,
        config: ScheduleConfig,
        isPanicHoldActive: Boolean = false
    ): ScheduleDecision {
        if (isPanicHoldActive || mode == ProtectionMode.ALWAYS_ON_24_7) {
            return ScheduleDecision(
                shouldShieldRunNow = true,
                nextTransitionTime = null,
                nextTransitionType = null
            )
        }
        if (mode == ProtectionMode.OFF) {
            return ScheduleDecision(
                shouldShieldRunNow = false,
                nextTransitionTime = null,
                nextTransitionType = null
            )
        }

        val inWindow = isWithinActiveWindow(now, config)
        return if (inWindow) {
            val stopAt = computeCurrentWindowEnd(now, config)
            ScheduleDecision(
                shouldShieldRunNow = true,
                nextTransitionTime = stopAt,
                nextTransitionType = ScheduleTransitionType.STOP_SHIELD
            )
        } else {
            val startAt = computeNextWindowStart(now, config)
            ScheduleDecision(
                shouldShieldRunNow = false,
                nextTransitionTime = startAt,
                nextTransitionType = ScheduleTransitionType.START_SHIELD
            )
        }
    }

    /**
     * Enforces desired shield state immediately and arms the next exact alarm transition.
     * Safe to invoke on user mode switch, exact alarm wakeup, WorkManager check, or BOOT_COMPLETED.
     */
    fun reconcileAndArm(
        now: ZonedDateTime,
        mode: ProtectionMode,
        config: ScheduleConfig,
        isPanicHoldActive: Boolean = false,
        triggerSource: String = "reconcile"
    ): ScheduleDecision {
        val decision = evaluateAt(now, mode, config, isPanicHoldActive)
        if (decision.shouldShieldRunNow) {
            if (!serviceController.isShieldForegroundServiceRunning()) {
                serviceController.startShieldForegroundService("$triggerSource:${mode.name}")
            }
        } else {
            if (serviceController.isShieldForegroundServiceRunning()) {
                serviceController.stopShieldForegroundService("$triggerSource:${mode.name}")
            }
        }

        val nextAt = decision.nextTransitionTime
        val nextType = decision.nextTransitionType
        if (nextAt != null && nextType != null) {
            alarmScheduler.scheduleNextTransition(
                triggerAtEpochMillis = nextAt.toInstant().toEpochMilli(),
                transitionType = nextType
            )
        } else {
            alarmScheduler.cancelScheduledTransitions()
        }
        return decision
    }

    private fun isWithinActiveWindow(now: ZonedDateTime, config: ScheduleConfig): Boolean {
        val time = now.toLocalTime()
        val today = now.dayOfWeek
        return if (!config.isOvernightWindow) {
            // Same-day window, e.g. 08:00 <= t < 22:00 on an active day
            today in config.activeDays && !time.isBefore(config.startTime) && time.isBefore(config.endTime)
        } else {
            // Overnight window, e.g. 22:00 -> 06:00 next morning
            val startedTonight = today in config.activeDays && !time.isBefore(config.startTime)
            val yesterday = today.minus(1)
            val startedLastNight = yesterday in config.activeDays && time.isBefore(config.endTime)
            startedTonight || startedLastNight
        }
    }

    private fun computeCurrentWindowEnd(now: ZonedDateTime, config: ScheduleConfig): ZonedDateTime {
        val time = now.toLocalTime()
        return if (!config.isOvernightWindow) {
            now.with(config.endTime)
        } else if (!time.isBefore(config.startTime)) {
            now.plusDays(1).with(config.endTime)
        } else {
            now.with(config.endTime)
        }
    }

    private fun computeNextWindowStart(now: ZonedDateTime, config: ScheduleConfig): ZonedDateTime {
        for (dayOffset in 0L..7L) {
            val candidateDay = now.plusDays(dayOffset)
            if (candidateDay.dayOfWeek in config.activeDays) {
                val candidateStart = candidateDay.with(config.startTime)
                if (candidateStart.isAfter(now)) {
                    return candidateStart
                }
            }
        }
        error("Unable to compute next start time for activeDays=${config.activeDays}")
    }
}
