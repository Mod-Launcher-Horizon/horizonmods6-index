// check-release.yml, scan job: adds the YARA matches to report.json as notes for the reviewer.
// Usage: tsx scripts/add-yara.ts <yara output>
import { readFileSync, writeFileSync } from "node:fs";
import { yaraFindings } from "./lib/yara.js";

const [, , matches = "yara.txt"] = process.argv;
const report = JSON.parse(readFileSync("report.json", "utf8"));
report.flags.push(...yaraFindings(readFileSync(matches, "utf8")));
writeFileSync("report.json", JSON.stringify(report, null, 1));
