"use strict";

// Browser-globals stub so Coinbin's browser-only library (coin.js) runs
// headlessly under node. This file is a test fixture, not part of Anvil.
//
// Why it is needed and what it fakes:
// - coin.js assigns its export to `window.coinjs` and reads
//   `document.location.{hostname,protocol}` at load time to build its
//   coinb.in API host strings. Those strings are never used by the captured
//   functions: the harness never calls the network paths (coinjs.ajax,
//   addressBalance, listUnspent, getTransaction, addUnspent) and never
//   attempts any connection.
// - window.location/screen/history, navigator and document.getElementById
//   are read only inside functions this harness never calls (entropy
//   collection in coinjs.newPrivkey, XML parsing in addUnspent). Calling
//   those here would throw; they are out of scope by design.
//
// Values are inert placeholders; nothing derived from them enters any
// captured fixture output.

globalThis.window = globalThis;
globalThis.document = { location: { hostname: "localhost", protocol: "https:" } };
