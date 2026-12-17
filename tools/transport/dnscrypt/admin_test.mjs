// Exercise the shipped script against a minimal DOM and scripted HTTP responses.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const src = new URL("../../../crates/tdnsd/src/crypt_admin.html", import.meta.url);
const elements = {};
for (const [, id] of readFileSync(src, "utf8").matchAll(/id="(\w+)"/g)) {
    elements[id] = {rows: [], append(row) { this.rows.push(row.textContent); },
        replaceChildren() { this.rows = []; }};
}
const {token, read, reload, stamp, message, details, schedule} = elements;
const calls = [];
let confirmed = false;
let status = 200;
let canReload = false;
const now = Math.floor(Date.now()/1000);
const cert = (serial, start, end) => ({serial, start:now+start, end:now+end, suite:2});
runInNewContext(readFileSync(new URL("crypt_admin.js", src), "utf8"), {
    document: {getElementById: id => elements[id], createElement: () => ({})},
    confirm: () => confirmed,
    fetch: async (path, opts) => {
        assert.equal(opts.headers.Authorization, "Bearer " + token.value);
        assert.equal(opts.credentials, "omit");
        assert.equal(opts.redirect, "error");
        calls.push([path, opts.method]);
        return {ok:status===200, status, json:async () => ({canReload, stamp:"public",
            certificates:[cert(1,-90,90),cert(2,-30,180),cert(3,120,240)]})};
    }
});
token.value = "reader";
await read.onclick();
assert.equal(reload.disabled, true);
assert.equal(stamp.value, "public");
assert.deepEqual(schedule.rows.map(row => row.split(" ")[0]), ["Retained","Advertised","Scheduled"]);
token.value = "operator";
token.oninput();
assert.equal(details.hidden, true);
assert.equal(stamp.value, "");
canReload = true;
await read.onclick();
assert.equal(reload.disabled, false);
await reload.onclick();
assert.equal(calls.length, 2);
confirmed = true;
await reload.onclick();
assert.deepEqual(calls.slice(2), [["/dnscrypt/reload","POST"],["/dnscrypt/status","GET"]]);
for (const [code, pattern] of [[409,/rejected/],[401,/access token/],[403,/Operator/],[503,/retrying/]]) {
    status = code;
    await read.onclick();
    assert.match(message.textContent, pattern);
    assert.equal(reload.disabled, true);
    assert.equal(details.hidden, true);
}
