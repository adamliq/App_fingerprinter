// One long engine operation at a time. The engine refuses every call but its quick ones (QUICK_CALLS: status, a session's
// details, the vector database's statistics, destinations, Threat IPs, Patterns, Campaigns, labels and notes, the SPL card) while one runs, with "busy with
// <name>" (src/worker/host.js call). The page starts each long one through runOp (app.jsx), which shows its progress box with
// Cancel until it ends (or reaches its last step: FINISHING below), or calls it outside runOp (a settings save, the run's
// export, the last run read again: no box). The page knows each one while the engine runs it, and refuses another asked for
// meanwhile itself, with these words and without sending it, so the running one keeps its box. A view that runs its own
// long operation when it opens (the Network graph's layout, the Embedding map's projection) waits for the running one
// instead and then runs (components.jsx useViewOp).

/** The engine's quick calls, which it answers whatever else runs (src/worker/host.js call; test/forms.test.mjs checks both agree). */
export const QUICK_CALLS = new Set(["status", "sessionDetail", "neighbours", "query", "vdbStats", "getSpl", "prompt", "destinations", "dispositions", "setDisposition",
  "threatSummary", "threatSources", "threatSource", "threatAddresses", "threatAddress", "threatExport",
  // the Patterns tab's library, drill-down and catalogue; the Campaigns tab's list, timeline and detail, and its Mark campaign
  // as … (one dispositions write, as setDisposition)
  "patterns", "campaigns", "setCampaignDisposition"]);

// each long operation as a sentence names it
const OP_NOUN = {
  loadSplunk: "the Splunk search", loadFiles: "the file load", buildBaseline: "the baseline build", detect: "detection", tune: "tuning",
  graph: "the graph layout", embeddingMap: "the embedding map", importBundle: "the baseline import", exportBundle: "the baseline export",
  acceptAsNormal: "the baseline update", undoAccept: "the baseline update", clear: "clearing the local data",
  // called outside runOp
  setConfig: "the settings save", resetConfig: "the settings reset", exportRun: "the run's export", getRun: "the page's read of the last run",
};
// the operations the progress box's Cancel stops until their last step: the engine looks for a cancel between their steps,
// and lets it in (the Splunk search's requests, the build's and detection's batches). Their last step runs to its end, so that
// a cancel never leaves half a result stored: the assembly of the sessions the searches returned, the save of the new
// baseline, detection's triage and saves (src/worker/host.js lastStep). Once the engine says one is in it, the box shows
// FINISHING in place of Cancel, and the words no longer offer Cancel; a Cancel pressed before the page knew is answered
// (lateCancelText). Not a graph layout, tuning, an import, an export, a clear or a baseline update: each runs to its end
// once started, Cancel or not. Nor an embedding map or a file load, which Cancel stops only in some cases (a UMAP
// projection, not a PCA one; a load of logs once a file is parsed, not one of a sessions file or a bundle): the words do
// not offer Cancel for them, and the progress box still has it
const CANCELS = new Set(["loadSplunk", "buildBaseline", "detect"]);
export const opNoun = (name) => OP_NOUN[name] || "another operation";
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);

/**
 * Why an action asked for while the operation `name` runs is not done (a toast); "or cancel it" only where Cancel stops it,
 * and not once it is in its last step (`final`), which Cancel no longer stops.
 */
export const busyText = (name, final = false) => `${capital(opNoun(name))} is still running: try again once it has finished${CANCELS.has(name) && !final ? ", or cancel it" : ""}.`;
/** What the progress box shows in place of Cancel once the operation is in its last step, which Cancel no longer stops. */
export const FINISHING = "Finishing: too late to cancel";
/** The toast when Cancel was pressed while the operation `name` ran, and it ran to its end all the same. */
export const lateCancelText = (name) => (CANCELS.has(name)
  ? `Too late to cancel: ${opNoun(name)} was already finishing, and has ended. Its result is kept.`
  : `Not cancelled: ${opNoun(name)} could not be stopped, and has ended.`);
/** What a view that waits for the operation `name` shows meanwhile. */
export const waitingText = (name) => `Waiting for ${opNoun(name)} to finish…`;

/** The error the page refuses a long call with while the operation `name` runs (runOp, app.jsx pageEngine; name "BusyError"). */
export function busyError(name, final = false) {
  const e = new Error(busyText(name, final));
  e.name = "BusyError";
  e.op = name;
  return e;
}
