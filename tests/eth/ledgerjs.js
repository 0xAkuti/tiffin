// Drives the Tiffin eth app's protocol with Ledger's own client code: @ledgerhq/hw-app-eth (what
// MetaMask, Rabby and Ambire use) over the HID framing of @ledgerhq/hw-transport-webhid, against
// the simulator (tiffin-apps `eth_sim`). Used by test_eth.py; needs NODE_PATH with those packages.
//
//   node ledgerjs.js SIM JOB.json   ->  JSON results on stdout
//
// With job.apdu_command (argv of a program reading hex APDU lines and writing hex replies,
// apdu_bridge.py), the APDUs go there instead: the board through the bridge.
"use strict";
const { spawn } = require("child_process");
const readline = require("readline");
const Transport = require("@ledgerhq/hw-transport").default;
const Eth = require("@ledgerhq/hw-app-eth").default;
const framing = require("@ledgerhq/hw-transport-webhid/lib/hid-framing").default;

class LineTransport extends Transport {
  constructor(argv) {
    super();
    this.proc = spawn(argv[0], argv.slice(1), { stdio: ["pipe", "pipe", "inherit"] });
    this.lines = [];
    this.waiters = [];
    readline.createInterface({ input: this.proc.stdout }).on("line", l => {
      const w = this.waiters.shift();
      if (w) w(l); else this.lines.push(l);
    });
  }
  nextLine() {
    return this.lines.length ? Promise.resolve(this.lines.shift()) : new Promise(r => this.waiters.push(r));
  }
  async exchange(apdu) {
    this.proc.stdin.write(Buffer.from(apdu).toString("hex") + "\n");
    return Buffer.from(await this.nextLine(), "hex");
  }
  async close() { this.proc.stdin.end(); }
}

class SimTransport extends Transport {
  constructor(sim, args) {
    super();
    this.proc = spawn(sim, args, { stdio: ["pipe", "pipe", "inherit"] });
    this.lines = [];
    this.waiters = [];
    readline.createInterface({ input: this.proc.stdout }).on("line", l => {
      const w = this.waiters.shift();
      if (w) w(l); else this.lines.push(l);
    });
    // as WebHID: a random channel
    this.channel = Math.floor(Math.random() * 0xffff);
  }
  nextLine() {
    return this.lines.length ? Promise.resolve(this.lines.shift()) : new Promise(r => this.waiters.push(r));
  }
  async exchange(apdu) {
    const f = framing(this.channel, 64);
    for (const b of f.makeBlocks(apdu)) this.proc.stdin.write(Buffer.from(b).toString("hex") + "\n");
    let acc = null, result;
    while (!(result = f.getReducedResult(acc))) acc = f.reduceResponse(acc, Buffer.from(await this.nextLine(), "hex"));
    return result;
  }
  async close() { this.proc.stdin.end(); }
}

async function main() {
  const [sim, jobFile] = process.argv.slice(2);
  const job = JSON.parse(require("fs").readFileSync(jobFile, "utf8"));
  const t = job.apdu_command ? new LineTransport(job.apdu_command) : new SimTransport(sim, job.sim_args || []);
  const eth = new Eth(t);
  const out = {};
  const run = async (name, fn) => {
    try { out[name] = await fn(); } catch (e) { out[name] = { error: String(e.message || e), statusCode: e.statusCode }; }
  };
  const path = job.path;
  await run("config", () => eth.getAppConfiguration());
  await run("address", () => eth.getAddress(path, false, true));
  await run("address_confirmed", () => eth.getAddress(path, true));
  await run("personal", () => eth.signPersonalMessage(path, Buffer.from(job.message).toString("hex")));
  await run("eip712", () => eth.signEIP712HashedMessage(path, job.domain_hash, job.message_hash));
  out.txs = [];
  for (const raw of job.txs) {
    try { out.txs.push(await eth.signTransaction(path, raw, null)); }
    catch (e) { out.txs.push({ error: String(e.message || e), statusCode: e.statusCode }); }
  }
  await t.close();
  console.log(JSON.stringify(out));
}
main().catch(e => { console.error(e); process.exit(1); });
