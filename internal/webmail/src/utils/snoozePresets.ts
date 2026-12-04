export interface SnoozePresetOption {
  key: "laterToday" | "tomorrowMorning" | "thisWeekend" | "nextWeek"
  target: Date
}

function atClock(base: Date, daysOffset: number, hours: number, minutes = 0): Date {
  const d = new Date(base.getTime())
  d.setDate(d.getDate() + daysOffset)
  d.setHours(hours, minutes, 0, 0)
  return d
}

export function buildSnoozePresets(now = new Date()): SnoozePresetOption[] {
  const laterToday = now.getHours() < 16
    ? atClock(now, 0, 18, 0)
    : new Date(now.getTime() + 3 * 60 * 60 * 1000)

  const tomorrowMorning = atClock(now, 1, 9, 0)

  const day = now.getDay() // 0 Sun .. 6 Sat
  let daysToSat = (6 - day + 7) % 7
  if (daysToSat === 0 && now.getHours() >= 9) daysToSat = 7
  const thisWeekend = atClock(now, daysToSat, 9, 0)

  let daysToMon = (1 - day + 7) % 7
  if (daysToMon === 0) daysToMon = 7
  const nextWeek = atClock(now, daysToMon, 9, 0)

  return [
    { key: "laterToday", target: laterToday },
    { key: "tomorrowMorning", target: tomorrowMorning },
    { key: "thisWeekend", target: thisWeekend },
    { key: "nextWeek", target: nextWeek },
  ]
}
