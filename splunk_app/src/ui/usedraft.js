// The views' hook for a form filled from stored values (drafts.js): fields the user has not edited follow the stored
// values, edited ones keep what was typed until it is used or saved.
import { useState, useEffect, useRef } from "preact/hooks";
import { draftOf, editDraft, followStored, takeStored } from "./drafts.js";

/**
 * stored: the fields' stored values ({key: value}), from the status at each render; same: drafts.js comparisons by key;
 * initial: a draft kept from an earlier visit of the view. Returns { draft: the fields as they show now (those not edited
 * already follow `stored`, from this render on), edit(key, value), take(keys): those fields take their stored values,
 * reset(values): the form filled again (after its own save) }.
 */
export function useDraft(stored, same, initial = null) {
  const [state, setState] = useState(() => (initial ? followStored(initial, stored, same) : draftOf(stored)));
  const latest = useRef(stored);
  latest.current = stored;
  const draft = followStored(state, stored, same);
  // the state keeps the stored values it follows; an update function, so an edit made after this render is never undone
  // (followStored returns the state itself when nothing changed, and Preact then does not render again)
  useEffect(() => { setState((d) => followStored(d, latest.current, same)); });
  const api = useRef(null);
  if (!api.current) {
    api.current = {
      edit: (k, v) => setState((d) => editDraft(followStored(d, latest.current, same), k, v, same)),
      take: (keys) => setState((d) => takeStored(followStored(d, latest.current, same), keys)),
      reset: (values) => setState(draftOf(values)),
    };
  }
  return { draft, ...api.current };
}
