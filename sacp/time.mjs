// SPDX-License-Identifier: Apache-2.0

// Explicit-offset RFC 3339 subset, millisecond resolution. Keep the signed spelling.
// Check the calendar before parsing. Date.parse alone normalizes e.g. February 30.
export function timestampMs(value) {
  if (typeof value !== "string" || value.length > 29) return NaN;
  const m = /^(\d{4})-(\d\d)-(\d\d)T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
  if (!m || value.endsWith("-00:00")) return NaN;
  const y = Number(m[1]), month = Number(m[2]), day = Number(m[3]);
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [0, 31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (month < 1 || month > 12 || day < 1 || day > days[month]) return NaN;
  return Date.parse(value);
}
