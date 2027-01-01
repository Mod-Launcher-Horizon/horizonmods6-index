// sign-index.yml, publish job: send the signed envelope to the gateway, byte for byte. Usage: tsx scripts/post-index.ts index.json
import { readFileSync } from "node:fs";
import { postIndex } from "./lib/gateway.js";

const [, , path = "index.json"] = process.argv;
console.log(await postIndex(new Uint8Array(readFileSync(path))));
