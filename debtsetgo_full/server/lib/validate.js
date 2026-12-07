// Small input validators. Each returns the cleaned value or throws HttpError(400).
import { HttpError } from "./errors.js";

const bad = (msg) => new HttpError(400, msg);
const isMissing = (v) => v === undefined || v === null || v === "";

export function requiredString(value, field, { max = 255 } = {}) {
  if (typeof value !== "string" || !value.trim()) throw bad(`${field} is required`);
  const s = value.trim();
  if (s.length > max) throw bad(`${field} must be at most ${max} characters`);
  return s;
}

export function optionalString(value, field, { max = 255 } = {}) {
  if (isMissing(value)) return null;
  if (typeof value !== "string") throw bad(`${field} must be text`);
  const s = value.trim();
  if (s.length > max) throw bad(`${field} must be at most ${max} characters`);
  return s || null;
}

export function email(value, field = "email") {
  // Not lowercased: existing accounts may have been stored with mixed case.
  const s = requiredString(value, field, { max: 100 });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) throw bad(`${field} must be a valid email address`);
  return s;
}

export function number(value, field, { min = -Infinity, max = Infinity, required = true, integer = false } = {}) {
  if (isMissing(value)) {
    if (required) throw bad(`${field} is required`);
    return null;
  }
  const n = Number(value);
  if (!Number.isFinite(n)) throw bad(`${field} must be a number`);
  if (integer && !Number.isInteger(n)) throw bad(`${field} must be a whole number`);
  if (n < min) throw bad(`${field} must be at least ${min}`);
  if (n > max) throw bad(`${field} must be at most ${max}`);
  return n;
}

export function positiveAmount(value, field, { max = 1e9 } = {}) {
  const n = number(value, field, { min: 0, max });
  if (n <= 0) throw bad(`${field} must be greater than 0`);
  return Math.round(n * 100) / 100;
}

/** Accepts YYYY-MM-DD and returns it unchanged. */
export function isoDate(value, field) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    throw bad(`${field} must be a date in YYYY-MM-DD format`);
  }
  const d = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== value) {
    throw bad(`${field} is not a real date`);
  }
  return value;
}

export function oneOf(value, field, allowed, { required = false } = {}) {
  if (isMissing(value)) {
    if (required) throw bad(`${field} is required`);
    return null;
  }
  if (!allowed.includes(value)) throw bad(`${field} must be one of: ${allowed.join(", ")}`);
  return value;
}

/** Route params such as :id — positive integer. */
export function idParam(value, field = "id") {
  return number(value, field, { min: 1, integer: true });
}
