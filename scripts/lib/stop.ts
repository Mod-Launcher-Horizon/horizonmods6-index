// How a guard that stops the build or the sign job tells the maintainers: on the run's page, in words, without a stack trace.
import { appendFileSync } from "node:fs";
import { GuardError } from "./build.js";

/** For a workflow command: a line break in the text would start a new one. */
export const escape = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");

/** Ends the job with this report. Anything that is not a guard is a fault of ours, and is thrown on as it is. */
export function stop(e: unknown, report: (e: GuardError) => { title: string; text: string }): never {
  if (!(e instanceof GuardError)) throw e;
  const r = report(e);
  console.log(`::error title=${escape(r.title).replace(/:/g, "%3A").replace(/,/g, "%2C")}::${escape(r.text)}`);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## ${r.title}\n\n${r.text}\n`);
  process.exit(1);
}
