"use strict";

// Drift gate for the captured Coinbin fixtures: re-executes every case in
// the registry (running the vendored coin.js) and byte-compares the result
// against the committed JSON. Exits nonzero on any drift or missing file.
//
// Usage (node v26.15.1):
//   PATH="/home/samer/pi-env/runtime/node/bin:$PATH" node demo/fixtures/run.js

const fs = require("node:fs");
const path = require("node:path");
const { buildRegistry, render } = require("./capture.js");

const HERE = __dirname;
const { cases } = buildRegistry();

let pass = 0;
let fail = 0;

for (const c of cases) {
    const file = path.join(HERE, c.dir, `${c.name}.json`);
    const label = `${c.dir}/${c.name}`;
    let onDisk;
    try {
        onDisk = fs.readFileSync(file, "utf8");
    } catch {
        console.log(`FAIL ${label}: missing fixture file ${path.relative(HERE, file)}`);
        fail++;
        continue;
    }
    const fresh = render(c);
    if (fresh === onDisk) {
        console.log(`PASS ${label}`);
        pass++;
    } else {
        console.log(`FAIL ${label}: recomputed output differs from committed fixture`);
        fail++;
    }
}

console.log(`${pass} passed, ${fail} failed, ${cases.length} total`);
process.exit(fail === 0 ? 0 : 1);
