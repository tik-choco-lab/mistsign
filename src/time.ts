import { MistsignError } from './errors.js'

export type TimeInput = Date | number
// Exact comparison for Go's RFC3339Nano (Date alone loses sub-ms precision).
export type Instant = bigint
export const MS = 1_000_000n
export const CLOCK_SKEW = 300_000n * MS
export const MAX_DELEGATION_DURATION = 400n * 24n * 60n * 60n * 1000n * MS

export function nowInstant(now: TimeInput = Date.now()): Instant {
  const ms = new Date(now instanceof Date ? now.getTime() : now).getTime()
  if (!Number.isFinite(ms)) throw new MistsignError('invalid-time')
  return BigInt(ms) * MS
}

/** Match Go time.Parse(RFC3339Nano), without Date.parse's calendar normalization. */
export function parseTime(value: unknown): Instant {
  if (typeof value !== 'string') throw new MistsignError('invalid-time')
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d+))?(Z|([+-])(\d{2}):(\d{2}))$/.exec(value)
  if (!match) throw new MistsignError('invalid-time')
  const [, y, mo, d, h, mi, s, frac = '', zone, sign, zh = '0', zm = '0'] = match
  const [year, month, day, hour, minute, second, zoneHour, zoneMinute] = [y, mo, d, h, mi, s, zh, zm].map(Number)
  if (month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59 ||
      zoneHour > 24 || zoneMinute > 60) throw new MistsignError('invalid-time')
  const date = new Date(0)
  date.setUTCFullYear(year, month - 1, day)
  date.setUTCHours(hour, minute, second, 0)
  if (date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) throw new MistsignError('invalid-time')
  const offset = zone === 'Z' ? 0 : (sign === '-' ? -1 : 1) * (zoneHour * 60 + zoneMinute) * 60_000
  return BigInt(date.getTime() - offset) * MS + BigInt(frac.slice(0, 9).padEnd(9, '0'))
}

export function formatTime(at: Instant): string {
  const millis = at / MS - (at < 0n && at % MS !== 0n ? 1n : 0n)
  const iso = new Date(Number(millis)).toISOString()
  // Go permits year 0000; normal phase-1 timestamps are exactly four digits.
  return iso.replace(/^([+-])(\d{6})(?=-)/, (_, sign: string, year: string) =>
    (sign === '-' ? '-' : '') + Number(year).toString().padStart(4, '0'))
}
