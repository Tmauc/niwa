import { expect, test } from "bun:test";
import { findApproval } from "../src/ship";

const SHA7 = "abc1234", SINCE = "2026-12-14T10:00:00.000Z";
const t1 = Date.parse("2026-12-14T10:05:00Z");
const t2 = Date.parse("2026-12-14T10:10:00Z");
const comment = (text: string, at: number) => ({ kind: "commented", actor: { kind: "owner" }, data: { text }, at });
const item = (...events: object[]) => ({ result: { events } });

test("a later refusal or cancellation revokes an earlier approval", () => {
  expect(findApproval(item(comment(`Pousser ${SHA7}`, t1), comment(`Ne pousse pas ${SHA7}`, t2)), SHA7, SINCE)).toBeNull();
  expect(findApproval(item(comment(`Pousser ${SHA7}`, t1), comment("Annuler finalement", t2)), SHA7, SINCE)).toBeNull();
});

test("prefix matches, questions, and wait instructions do not approve", () => {
  expect(findApproval(item(comment("Pousser abc12345", t1)), SHA7, SINCE)).toBeNull();
  expect(findApproval(item(comment(`Je pousse ${SHA7} ?`, t1)), SHA7, SINCE)).toBeNull();
  expect(findApproval(item(comment(`Attends avant de pousser ${SHA7}`, t1)), SHA7, SINCE)).toBeNull();
  expect(findApproval(item(comment(`Stop, push ${SHA7}`, t1)), SHA7, SINCE)).toBeNull();
});
