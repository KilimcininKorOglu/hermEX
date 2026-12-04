import { describe, it, expect } from "vitest"
import { buildSnoozePresets } from "./snoozePresets"

describe("snoozePresets", () => {
  it("computes future presets from morning weekday", () => {
    const wedMorning = new Date(2026, 4, 6, 10, 15, 0, 0) // Wed May 6 2026
    const presets = buildSnoozePresets(wedMorning)
    expect(presets).toHaveLength(4)
    expect(presets.every((p) => p.target.getTime() > wedMorning.getTime())).toBe(true)
    expect(presets[0].key).toBe("laterToday")
    expect(presets[0].target.getHours()).toBe(18)
    expect(presets[1].key).toBe("tomorrowMorning")
    expect(presets[1].target.getDate()).toBe(7)
    expect(presets[1].target.getHours()).toBe(9)
    expect(presets[2].key).toBe("thisWeekend")
    expect(presets[2].target.getDay()).toBe(6)
    expect(presets[3].key).toBe("nextWeek")
    expect(presets[3].target.getDay()).toBe(1)
  })
})
