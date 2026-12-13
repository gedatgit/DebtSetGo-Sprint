// Tests for lib/validate.js (input checks used by the routes).
import { test } from "node:test";
import assert from "node:assert/strict";
import { email, idParam, isoDate, number, oneOf, positiveAmount, requiredString } from "../lib/validate.js";
import { HttpError } from "../lib/errors.js";

const is400 = (fn) => assert.throws(fn, (e) => e instanceof HttpError && e.status === 400);

test("requiredString trims and enforces length", () => {
  assert.equal(requiredString("  hi ", "f"), "hi");
  is400(() => requiredString("   ", "f"));
  is400(() => requiredString(5, "f"));
  is400(() => requiredString("abc", "f", { max: 2 }));
});

test("email", () => {
  assert.equal(email("a@b.co"), "a@b.co");
  is400(() => email("a@b"));
  is400(() => email(""));
});

test("number and positiveAmount", () => {
  assert.equal(number("12.5", "n"), 12.5);
  assert.equal(number("", "n", { required: false }), null);
  is400(() => number("abc", "n"));
  is400(() => number(1.5, "n", { integer: true }));
  assert.equal(positiveAmount("10.005", "a"), 10.01);
  is400(() => positiveAmount(0, "a"));
});

test("isoDate rejects impossible dates", () => {
  assert.equal(isoDate("2028-02-29", "d"), "2028-02-29");
  is400(() => isoDate("2027-02-29", "d"));
  is400(() => isoDate("01/02/2027", "d"));
});

test("oneOf and idParam", () => {
  assert.equal(oneOf("a", "f", ["a", "b"]), "a");
  assert.equal(oneOf(undefined, "f", ["a"]), null);
  is400(() => oneOf("c", "f", ["a", "b"]));
  is400(() => oneOf(undefined, "f", ["a"], { required: true }));
  assert.equal(idParam("7"), 7);
  is400(() => idParam("0"));
  is400(() => idParam("1; DROP TABLE users"));
});
