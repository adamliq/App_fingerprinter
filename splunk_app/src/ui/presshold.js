// Holding back page updates during a press.
//
// An update that arrives while a pointer is pressing can move what is under it (a hint grows, so the button below
// it moves), and the click then lands elsewhere. show(apply) runs `apply` at once, or - during a press - keeps the
// latest one and runs it in a timeout once the press has ended, unless another press has begun by then.
//  * A mouse click comes in the same task as its pointerup and mouseup, so the timeout runs after it.
//  * A tap's click can come about 300 ms after the finger lifts (phones wait for a double tap), so a press by finger
//    or pen ends at that click, or 700 ms after the last finger lifts. While another finger is down it goes on.
//  * Ends whose pointerup can go missing: a context menu opened by a primary press (ctrl-click on a Mac), a drag
//    (which takes over every pointer: a pen gets no pointercancel), a select's popup (Firefox gives mouseup only),
//    and any other: a key pressed (not a modifier, nor a repeat), or the mouse moved with no button down (then
//    300 ms later, so a press right after the move still holds), or the window losing focus (the window's own blur
//    only: an element's blur does not end a press, since a press moves focus at its mousedown).
// Pure apart from the timers, which tests inject; attachPressHold wires it to the page.

const MODIFIER = /^(?:Shift|Control|Alt|AltGraph|Meta|OS|CapsLock|Fn|FnLock|Hyper|Super|NumLock|ScrollLock)$/;
export const TAP_CLICK_WAIT = 700;
export const IDLE_MOVE_WAIT = 300;

export function pressHold({ setTimer = (f, ms) => setTimeout(f, ms), clearTimer = (t) => clearTimeout(t) } = {}) {
  const fingers = new Set(); // touch and pen pointers down
  let pressed = false, tap = false, timer = null, held = null;
  const stop = () => { if (timer !== null) clearTimer(timer); timer = null; };
  const flush = () => {
    timer = null;
    if (pressed || !held) return;
    const apply = held;
    held = null;
    apply();
  };
  const end = (delay = 0) => {
    stop();
    tap = false;
    pressed = false;
    timer = setTimer(flush, delay);
  };
  return {
    get pressed() { return pressed; },
    show(apply) {
      if (pressed) held = apply;
      else { held = null; apply(); } // an older answer still waiting for its timeout must not run after this one
    },
    pointerdown(e) {
      if (e.pointerType !== "mouse") fingers.add(e.pointerId);
      if (e.button === 0) { stop(); tap = false; pressed = true; }
    },
    // pointerup, pointercancel, mouseup, contextmenu
    up(e) {
      if (e.pointerId !== undefined && e.type.startsWith("pointer")) fingers.delete(e.pointerId);
      if (fingers.size) return;
      if (e.type === "pointerup" && e.pointerType !== "mouse" && pressed) {
        stop();
        tap = true;
        timer = setTimer(() => end(), TAP_CLICK_WAIT);
      } else end();
    },
    click() { if (tap) end(); },
    pointermove(e) { if (pressed && !tap && !fingers.size && e.pointerType === "mouse" && !(e.buttons & 1)) end(IDLE_MOVE_WAIT); },
    keydown(e) { if (pressed && !tap && !fingers.size && !e.repeat && !MODIFIER.test(e.key)) end(); },
    // a drag, or the window losing focus: no pointer is pressing any more
    lost() { fingers.clear(); end(); },
    dispose() { stop(); held = null; fingers.clear(); pressed = tap = false; },
  };
}

/**
 * Listens on the page for the hold's events; returns the function that stops it. The document's listeners use the
 * capture phase, so a handler that stops an event cannot hide it. The window's blur must not: on the window a
 * capture listener also gets the blur of every element in the page, and the press that moves focus would end itself.
 */
export function attachPressHold(hold, doc = document, win = window) {
  const blur = (e) => { if (e.target === win) hold.lost(); };
  const on = [
    [doc, "pointerdown", hold.pointerdown, true], [doc, "pointerup", hold.up, true],
    [doc, "pointercancel", hold.up, true], [doc, "mouseup", hold.up, true], [doc, "contextmenu", hold.up, true],
    [doc, "click", hold.click, true], [doc, "pointermove", hold.pointermove, true],
    [doc, "keydown", hold.keydown, true], [doc, "dragstart", hold.lost, true],
    [win, "blur", blur, false],
  ];
  for (const [target, type, f, capture] of on) target.addEventListener(type, f, capture);
  return () => {
    for (const [target, type, f, capture] of on) target.removeEventListener(type, f, capture);
    hold.dispose();
  };
}
