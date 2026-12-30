import { test } from "node:test";
import assert from "node:assert/strict";
import { parse, action } from "../src/state.js";
const snapshot =
  "rules\n127.0.0.1:8000 configured=192.0.2.1:80 enabled=true desired=192.0.2.1:80 observed=192.0.2.1:80 config_state=Match listener_ready=false sampled=1\nssh\ncam on lab R 127.0.0.1:8022 127.0.0.1:22 client=system signed=true listener_ready=unknown\nprofiles\nlab ssh.example 2222 jack fingerprint";
test("matching mapping is independent of listener readiness", () => {
  const [r, s] = parse(snapshot, 1500).rows;
  assert.equal(r.status, "未监听");
  assert.equal(r.match, "一致");
  assert.deepEqual(action(r, "disable"), ["disable", "8000"]);
  assert.equal(s.status, "待确认");
  assert.equal(s.left, "ssh.example");
  assert.equal(s.right, "本机");
  assert.deepEqual(action(s, "disable"), ["ssh", "stop", "cam"]);
});
test("expired observations cannot assert readiness", () => {
  const [r] = parse(snapshot.replace("ready=false", "ready=true"), 9000).rows;
  assert.equal(r.status, "待确认");
  assert.equal(r.match, "已过期");
});
test("partial data is rejected", () => assert.throws(() => parse("rules")));
