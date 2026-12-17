// sign-index.yml, publish job: send the signed envelope to the gateway, byte for byte. Usage: tsx scripts/post-index.ts index.json
import { readFileSync } from "node:fs";
import { gateway } from "./lib/gateway.js";

const [, , path = "index.json"] = process.argv;
const res = await gateway("/index", { method: "POST", headers: { "content-type": "application/json" }, body: readFileSync(path) });
console.log(await res.text());
