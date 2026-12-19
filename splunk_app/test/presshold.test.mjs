import { test } from "node:test";
import assert from "node:assert/strict";
import { pressHold, attachPressHold, TAP_CLICK_WAIT, IDLE_MOVE_WAIT } from "../src/ui/presshold.js";

// A fake clock: timers run in order when the test advances time; `log` records what happened when.
function rig() {
  let now = 0, seq = 0;
  const timers = new Map(), log = [];
  const hold = pressHold({
    setTimer: (f, ms) => { const id = ++seq; timers.set(id, { at: now + ms, f }); return id; },
    clearTimer: (id) => timers.delete(id),
  });
  const advance = (ms) => {
    const until = now + ms;
    for (;;) {
      const due = [...timers].filter(([, t]) => t.at <= until).sort((a, b) => a[1].at - b[1].at || a[0] - b[0])[0];
      if (!due) break;
      timers.delete(due[0]);
      now = due[1].at;
      due[1].f();
    }
    now = until;
  };
  const answer = (name) => hold.show(() => log.push(`${name}@${now}`));
  const mouse = (type, extra = {}) => ({ type, pointerType: "mouse", pointerId: 1, button: 0, buttons: 0, ...extra });
  const touch = (type, id = 7, extra = {}) => ({ type, pointerType: "touch", pointerId: id, button: 0, buttons: 0, ...extra });
  const click = () => { hold.click(); log.push(`click@${now}`); };
  return { hold, advance, answer, mouse, touch, click, log, timers: () => timers.size };
}

test("press hold: an answer is shown at once unless a press is under way", () => {
  const r = rig();
  r.answer("A");
  assert.deepEqual(r.log, ["A@0"]);
  r.hold.pointerdown(r.mouse("pointerdown", { button: 2, buttons: 2 }));
  r.answer("B");
  assert.deepEqual(r.log, ["A@0", "B@0"], "a right-button press does not hold");
});

test("press hold: a mouse press holds the answer until after its click", () => {
  const r = rig();
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("old");
  r.answer("A"); // the latest wins
  r.advance(500);
  assert.deepEqual(r.log, []);
  r.hold.up(r.mouse("pointerup"));
  r.hold.up(r.mouse("mouseup"));
  r.click(); // same task as pointerup and mouseup: before the timeout
  r.advance(0);
  assert.deepEqual(r.log, ["click@500", "A@500"]);
});

test("press hold: a new press before the timeout keeps holding (lost pointerup, then move and press)", () => {
  const r = rig();
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("A"); // the pointerup is never seen (a select popup ate it)
  r.hold.pointermove(r.mouse("pointermove", { buttons: 1 }));
  r.advance(1000);
  assert.deepEqual(r.log, [], "a move with the button down is still a press");
  r.hold.pointermove(r.mouse("pointermove"));
  r.advance(IDLE_MOVE_WAIT - 1);
  r.hold.pointerdown(r.mouse("pointerdown")); // the press right after the move
  r.advance(1000);
  assert.deepEqual(r.log, []);
  r.hold.up(r.mouse("pointerup"));
  r.click();
  r.advance(0);
  assert.deepEqual(r.log, ["click@2299", "A@2299"]);
  // a move and no press: shown IDLE_MOVE_WAIT later
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("B");
  r.hold.pointermove(r.mouse("pointermove"));
  r.advance(IDLE_MOVE_WAIT);
  assert.equal(r.log.at(-1), `B@${2299 + IDLE_MOVE_WAIT}`);
  // even when the press after the move ends at once, the answer waits for its click
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("C");
  r.hold.up(r.mouse("pointerup"));
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.advance(0);
  assert.equal(r.log.at(-1), `B@${2299 + IDLE_MOVE_WAIT}`);
});

test("press hold: a tap holds until its click, which can come about 300 ms after the finger lifts", () => {
  const r = rig();
  r.hold.pointerdown(r.touch("pointerdown"));
  r.hold.up(r.touch("pointerup"));
  r.answer("A"); // in the gap between the lift and the click
  r.advance(300);
  assert.deepEqual(r.log, []);
  r.hold.up({ type: "mouseup" }); // compat mouse events come with the click, in one task
  r.click();
  r.advance(0);
  assert.deepEqual(r.log, ["click@300", "A@300"]);
  // no click (a long press, a tap on nothing): TAP_CLICK_WAIT after the lift
  r.hold.pointerdown(r.touch("pointerdown"));
  r.answer("B");
  r.hold.up(r.touch("pointerup"));
  r.advance(TAP_CLICK_WAIT - 1);
  assert.equal(r.log.length, 2);
  r.advance(1);
  assert.equal(r.log.at(-1), `B@${300 + TAP_CLICK_WAIT}`);
  // a scroll gesture: pointercancel ends it
  r.hold.pointerdown(r.touch("pointerdown"));
  r.answer("C");
  r.hold.up(r.touch("pointercancel"));
  r.advance(0);
  assert.equal(r.log.at(-1), `C@${300 + TAP_CLICK_WAIT}`);
  // no compat mouse events (a page cancelled the pointerdown): the click itself ends the wait
  r.hold.pointerdown(r.touch("pointerdown"));
  r.hold.up(r.touch("pointerup"));
  r.answer("D");
  r.advance(250);
  r.click();
  r.advance(0);
  assert.deepEqual(r.log.slice(-2), [`click@${550 + TAP_CLICK_WAIT}`, `D@${550 + TAP_CLICK_WAIT}`]);
  assert.equal(r.timers(), 0, "the tap's own timeout is cleared");
});

test("press hold: while another finger is down it goes on; a context menu from a long press does not end it", () => {
  const r = rig();
  r.hold.pointerdown(r.touch("pointerdown", 1));
  r.hold.pointerdown(r.touch("pointerdown", 2));
  r.answer("A");
  r.hold.up(r.touch("pointerup", 1));
  r.hold.up({ type: "contextmenu", pointerId: 2 }); // a PointerEvent in Chromium, but not a pointer* type
  r.hold.up({ type: "mouseup" });
  r.advance(5000);
  assert.deepEqual(r.log, []);
  r.hold.up(r.touch("pointerup", 2));
  r.advance(TAP_CLICK_WAIT);
  assert.deepEqual(r.log, [`A@${5000 + TAP_CLICK_WAIT}`]);
});

test("press hold: keys end a press whose pointerup was lost, but not modifiers or repeats", () => {
  const r = rig();
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("A");
  for (const key of ["Shift", "Control", "Alt", "Meta", "CapsLock"]) r.hold.keydown({ key });
  r.hold.keydown({ key: "a", repeat: true });
  r.advance(100);
  assert.deepEqual(r.log, [], "Shift+click and a held modifier's repeats keep holding");
  r.hold.keydown({ key: "Tab" });
  r.advance(0);
  assert.deepEqual(r.log, ["A@100"]);
  // not during a tap's wait for its click
  r.hold.pointerdown(r.touch("pointerdown"));
  r.hold.up(r.touch("pointerup"));
  r.answer("B");
  r.hold.keydown({ key: "a" });
  r.advance(0);
  assert.deepEqual(r.log, ["A@100"]);
});

test("press hold: a drag or the window losing focus ends every press (a pen drag gets no pointerup)", () => {
  const r = rig();
  r.hold.pointerdown({ type: "pointerdown", pointerType: "pen", pointerId: 2, button: 0 });
  r.answer("A");
  r.hold.lost(); // dragstart
  r.advance(0);
  assert.deepEqual(r.log, ["A@0"]);
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("B");
  r.hold.up(r.mouse("pointerup"));
  r.advance(0);
  assert.deepEqual(r.log, ["A@0", "B@0"], "nothing left stuck: the pen is no longer counted as down");
  r.hold.pointerdown(r.touch("pointerdown"));
  r.answer("C");
  r.hold.lost(); // blur
  r.advance(0);
  assert.deepEqual(r.log, ["A@0", "B@0", "C@0"]);
});

test("press hold: a newer answer shown at once is not followed by an older held one", () => {
  const r = rig();
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("old");
  r.hold.pointermove(r.mouse("pointermove")); // a lost pointerup: shown IDLE_MOVE_WAIT later...
  r.advance(100);
  r.answer("new"); // ...but a newer answer comes first
  r.advance(IDLE_MOVE_WAIT);
  assert.deepEqual(r.log, ["new@100"]);
});

test("press hold: dispose drops a held answer and the press", () => {
  const r = rig();
  r.hold.pointerdown(r.touch("pointerdown"));
  r.answer("A");
  r.hold.dispose();
  assert.equal(r.hold.pressed, false);
  r.advance(TAP_CLICK_WAIT);
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.hold.up(r.mouse("pointerup")); // would be ignored while the finger was still counted as down
  r.advance(0);
  assert.deepEqual(r.log, [], "the held answer is dropped");
  r.answer("B");
  assert.deepEqual(r.log, [`B@${TAP_CLICK_WAIT}`]);
  // a tap's wait for its click is cancelled too
  r.hold.pointerdown(r.touch("pointerdown"));
  r.hold.up(r.touch("pointerup"));
  assert.equal(r.timers(), 1);
  r.hold.dispose();
  assert.equal(r.timers(), 0);
});

test("press hold: a mouse move or a key does not end a finger's press, nor a tap's wait for its click", () => {
  const r = rig();
  r.hold.pointerdown(r.touch("pointerdown"));
  r.answer("A");
  r.hold.pointermove(r.mouse("pointermove"));
  r.hold.keydown({ key: "a" });
  r.advance(1000);
  assert.deepEqual(r.log, [], "a finger is down");
  r.hold.up(r.touch("pointerup"));
  r.hold.pointermove(r.mouse("pointermove")); // a touch screen with a mouse: it moves while the tap waits
  r.advance(IDLE_MOVE_WAIT + 100);
  assert.deepEqual(r.log, []);
  r.click();
  r.advance(0);
  const t = 1000 + IDLE_MOVE_WAIT + 100;
  assert.deepEqual(r.log, [`click@${t}`, `A@${t}`]);
  // a pen hovering says nothing about the mouse's button: only the mouse's own buttonless move ends its press
  r.hold.pointerdown(r.mouse("pointerdown"));
  r.answer("B");
  r.hold.pointermove({ type: "pointermove", pointerType: "pen", pointerId: 2, buttons: 0 });
  r.advance(IDLE_MOVE_WAIT);
  assert.equal(r.log.at(-1), `A@${t}`);
  r.hold.pointermove(r.mouse("pointermove"));
  r.advance(IDLE_MOVE_WAIT);
  assert.equal(r.log.at(-1), `B@${t + 2 * IDLE_MOVE_WAIT}`);
});

// Fake event targets that keep each listener with its phase, so the tests below go through the wiring.
function page() {
  const target = (name) => {
    const on = new Map();
    return {
      name, on,
      addEventListener: (t, f, capture) => { assert.ok(!on.has(t), `${name} ${t} added twice`); on.set(t, { f, capture }); },
      removeEventListener: (t, f, capture) => {
        assert.equal(on.get(t)?.f, f);
        assert.equal(on.get(t).capture, capture);
        on.delete(t);
      },
      fire: (t, e = {}) => on.get(t).f({ type: t, target: e.target ?? null, ...e }),
    };
  };
  return { doc: target("document"), win: target("window") };
}

test("attachPressHold: document listeners in the capture phase, the window's blur in the bubble phase", () => {
  const { doc, win } = page();
  const detach = attachPressHold(pressHold(), doc, win);
  assert.deepEqual([...doc.on.keys()].sort(),
    ["click", "contextmenu", "dragstart", "keydown", "mouseup", "pointercancel", "pointerdown", "pointermove", "pointerup"]);
  for (const [t, { capture }] of doc.on) assert.equal(capture, true, t);
  assert.deepEqual([...win.on.keys()], ["blur"]);
  assert.equal(win.on.get("blur").capture, false, "a capture blur on the window gets every element's blur");
  detach();
  assert.equal(doc.on.size + win.on.size, 0);
});

test("attachPressHold: the wired events hold and end a press", () => {
  const r = rig();
  const { doc, win } = page();
  const detach = attachPressHold(r.hold, doc, win);
  const mouse = (t, extra) => doc.fire(t, r.mouse(t, extra));
  const field = { tagName: "INPUT" };

  // the press moves focus: the field's blur must not end it
  mouse("pointerdown");
  win.fire("blur", { target: field });
  r.answer("A");
  doc.fire("keydown", { key: "Shift" });
  doc.fire("keydown", { key: "a", repeat: true });
  r.advance(100);
  assert.deepEqual(r.log, []);
  assert.equal(r.hold.pressed, true);
  mouse("pointerup");
  doc.fire("mouseup", {});
  r.advance(0);
  assert.deepEqual(r.log, ["A@100"]);

  // the window's own blur does
  mouse("pointerdown");
  r.answer("B");
  win.fire("blur", { target: win });
  r.advance(0);
  assert.deepEqual(r.log.at(-1), "B@100");

  // a pen drag: dragstart ends it, and the pen is not left counted as down
  doc.fire("pointerdown", { pointerType: "pen", pointerId: 3, button: 0 });
  r.answer("C");
  doc.fire("dragstart");
  r.advance(0);
  assert.equal(r.log.at(-1), "C@100");
  mouse("pointerdown");
  r.answer("D");
  mouse("pointerup");
  r.advance(0);
  assert.equal(r.log.at(-1), "D@100");

  // a key that is not a modifier ends a press whose pointerup was lost
  mouse("pointerdown");
  r.answer("E");
  doc.fire("keydown", { key: "Tab" });
  r.advance(0);
  assert.equal(r.log.at(-1), "E@100");

  // a buttonless move ends it IDLE_MOVE_WAIT later; a move with the button down does not
  mouse("pointerdown");
  r.answer("F");
  mouse("pointermove", { buttons: 1 });
  r.advance(IDLE_MOVE_WAIT);
  assert.equal(r.log.at(-1), "E@100");
  mouse("pointermove");
  r.advance(IDLE_MOVE_WAIT);
  assert.equal(r.log.at(-1), `F@${100 + 2 * IDLE_MOVE_WAIT}`);

  // a tap: held until its click, a context menu does not end a finger's press
  const t0 = 100 + 2 * IDLE_MOVE_WAIT;
  doc.fire("pointerdown", r.touch("pointerdown"));
  r.answer("G");
  doc.fire("contextmenu", { pointerId: 7 });
  doc.fire("pointerup", r.touch("pointerup"));
  r.advance(200);
  assert.equal(r.log.at(-1), `F@${t0}`);
  doc.fire("click");
  r.advance(0);
  assert.equal(r.log.at(-1), `G@${t0 + 200}`);

  // a primary press that opens a context menu (ctrl-click on a Mac) ends at the contextmenu
  mouse("pointerdown");
  r.answer("H");
  doc.fire("contextmenu", {});
  r.advance(0);
  assert.equal(r.log.at(-1), `H@${t0 + 200}`);

  // after detaching, nothing is held and no event reaches the hold
  mouse("pointerdown");
  r.answer("I");
  detach();
  assert.equal(r.hold.pressed, false);
  r.advance(TAP_CLICK_WAIT);
  assert.equal(r.log.at(-1), `H@${t0 + 200}`);
  assert.equal(r.timers(), 0);
});

test("attachPressHold: pointercancel and a lone mouseup end a press; another finger still down keeps it", () => {
  const r = rig();
  const { doc, win } = page();
  attachPressHold(r.hold, doc, win);
  // a touch scroll: pointercancel and no pointerup
  doc.fire("pointerdown", r.touch("pointerdown", 5));
  r.answer("A");
  doc.fire("pointercancel", r.touch("pointercancel", 5));
  r.advance(0);
  assert.deepEqual(r.log, ["A@0"]);
  // a select's popup in Firefox: pointerdown, then only a mouseup
  doc.fire("pointerdown", r.mouse("pointerdown"));
  r.answer("B");
  doc.fire("mouseup", { button: 0 });
  r.advance(0);
  assert.deepEqual(r.log, ["A@0", "B@0"]);
  // one of two fingers lifts and its compat mouseup comes: the other finger is still down
  doc.fire("pointerdown", r.touch("pointerdown", 8));
  doc.fire("pointerdown", r.touch("pointerdown", 9));
  r.answer("C");
  doc.fire("pointerup", r.touch("pointerup", 8));
  doc.fire("mouseup", { button: 0 });
  r.advance(1000);
  assert.deepEqual(r.log, ["A@0", "B@0"]);
  doc.fire("pointerup", r.touch("pointerup", 9));
  doc.fire("click");
  r.advance(0);
  assert.deepEqual(r.log, ["A@0", "B@0", "C@1000"]);
  // palm rejection: a touch is cancelled while the pen is still down
  doc.fire("pointerdown", { pointerType: "pen", pointerId: 2, button: 0 });
  doc.fire("pointerdown", r.touch("pointerdown", 7));
  r.answer("D");
  doc.fire("pointercancel", r.touch("pointercancel", 7));
  r.advance(1000);
  assert.equal(r.log.at(-1), "C@1000");
  doc.fire("pointerup", { pointerType: "pen", pointerId: 2, button: 0 });
  doc.fire("click");
  r.advance(0);
  assert.equal(r.log.at(-1), "D@2000");
});
