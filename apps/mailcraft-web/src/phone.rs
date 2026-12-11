//! Phones (Kojalytics, Dec 2026). Most visitors open the browser app from an ad on a phone, where the
//! desktop layout gets about 375 CSS pixels. On a phone-sized page (narrower than 700 or lower than
//! 500 CSS pixels, upright or sideways) the app zooms its interface out a little, so menus and
//! toolbars fit, and starts with its side panels closed, so the document has the width.
//! Computers and tablets see no change.

/// The browser window in CSS pixels.
fn css_size() -> Option<(f32, f32)> {
    let w = web_sys::window()?;
    Some((w.inner_width().ok()?.as_f64()? as f32, w.inner_height().ok()?.as_f64()? as f32))
}

/// The page is phone-sized: narrower than 700 or lower than 500 CSS pixels.
pub fn is_phone() -> bool {
    css_size().is_some_and(|(w, h)| w < 700.0 || h < 500.0)
}

/// The interface zoom for this page: 1 on a computer; on a phone the window's shorter side over 440,
/// between 0.8 and 1 (0.85 on a 375-pixel phone). The same upright and sideways.
pub fn zoom() -> f32 {
    match css_size() {
        Some((w, h)) if w < 700.0 || h < 500.0 => (w.min(h) / 440.0).clamp(0.8, 1.0),
        _ => 1.0,
    }
}

/// egui turns on drag-to-scroll only after it has seen a touch, so a phone's first swipe would
/// select or drag instead of scroll. On a touch-first device, tell it on the first frame, and
/// keep the on-screen keyboard for typing ([`Keyboard`]).
pub fn announce_touch(ctx: &egui::Context, raw: &mut egui::RawInput) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    if !coarse() {
        return;
    }
    // A finger has no pen pressure, but the browser gives it a force all the same (Safari on an
    // iPhone: 0, so a brush drew hairlines). The force stays only for a stylus (Apple Pencil).
    if !STYLUS.load(Ordering::Relaxed) {
        for e in &mut raw.events {
            if let egui::Event::Touch { device_id: egui::TouchDeviceId(0), force, .. } = e {
                *force = None;
            }
        }
    }
    if DONE.swap(true, Ordering::Relaxed) {
        return;
    }
    if let Some(w) = web_sys::window() {
        use web_sys::js_sys::Reflect;
        use web_sys::wasm_bindgen::{JsCast, JsValue, closure::Closure};
        let pen = Closure::<dyn FnMut(JsValue)>::new(|e: JsValue| {
            let touch = Reflect::get(&e, &"changedTouches".into()).and_then(|l| Reflect::get_u32(&l, 0));
            let kind = touch.and_then(|t| Reflect::get(&t, &"touchType".into())).ok().and_then(|k| k.as_string());
            STYLUS.store(kind.as_deref() == Some("stylus"), Ordering::Relaxed);
        });
        w.add_event_listener_with_callback_and_bool("touchstart", pen.as_ref().unchecked_ref(), true).ok();
        pen.forget();
    }
    raw.events.push(egui::Event::Touch {
        device_id: egui::TouchDeviceId(0),
        id: egui::TouchId(u64::MAX),
        phase: egui::TouchPhase::Cancel,
        pos: egui::Pos2::ZERO,
        force: None,
    });
    ctx.add_plugin(Keyboard::default());
    // Room for the passes the keyboard runs after a tap (egui's default is two passes in all).
    ctx.options_mut(|o| o.max_passes = o.max_passes.max(std::num::NonZeroUsize::new(3).unwrap()));
    // The hidden text field egui types through: no AutoFill, word suggestions or autocorrect in
    // a bar above the keyboard (egui takes each letter as it comes, so a correction of a word
    // already typed could not reach the document anyway).
    if let Some(field) = web_sys::window().and_then(|w| w.document()).and_then(|d| d.query_selector("input").ok().flatten()) {
        for (name, value) in [("autocomplete", "off"), ("autocorrect", "off"), ("spellcheck", "false")] {
            field.set_attribute(name, value).ok();
        }
    }
}

/// The last touch to go down was a stylus's (its `touchType`).
static STYLUS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A finger that moves no further than this (points) between down and up taps: egui's click distance.
const TAP: f32 = 6.0;

/// On a phone the keyboard covers half the screen, so it comes up only when a finger taps into
/// text: a text field or a document's page, or the text being edited, near its cursor. egui would bring it up whenever a
/// text cursor is on: as soon as a document opens, and again after every swipe over it, and the
/// keyboard's ✓ could not put it away. Put away, it stays down until the next tap into text.
/// While it is up the page gives the app only the screen above it (`--kjvh`), and the text being
/// typed is scrolled up out from under it.
#[derive(Default)]
struct Keyboard {
    now: f64,
    /// The app's screen, and its text cursor, in the frame before.
    screen: Option<egui::Rect>,
    cursor: Option<egui::Rect>,
    /// Where the finger went down and when, and whether it has since moved too far to tap.
    press: Option<(egui::Pos2, f64, bool)>,
    /// The last tap, until it brings up the keyboard or a new press comes.
    tap: Option<Tap>,
    /// The app had a text cursor in the frame before.
    had_cursor: bool,
    /// The keyboard is wanted, and the text field has had the focus (the keyboard has been up) since.
    on: bool,
    up: bool,
}

impl egui::Plugin for Keyboard {
    fn debug_name(&self) -> &'static str {
        "phone keyboard"
    }

    fn input_hook(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        use egui::{Event, PointerButton};
        self.now = raw.time.unwrap_or(self.now);
        // The keyboard came up and the app's screen shrank to the part above it: scroll what is being
        // typed up into view, as a swipe would (apps keep their own place for it).
        let screen = raw.screen_rect.or(self.screen).unwrap_or(egui::Rect::ZERO);
        let shrank = self.screen.is_some_and(|s| screen.height() < s.height() - 100.0);
        self.screen = Some(screen);
        if shrank
            && self.on
            && let Some(c) = self.cursor
        {
            // Clear of a status bar along the screen's foot, with a line to spare.
            let hidden = c.bottom() + 64.0 - screen.bottom();
            if hidden > 0.0 {
                // Over the app's content: low on the new screen, above any status bar along its foot.
                let at = egui::pos2(c.center().x.clamp(screen.left() + 1.0, screen.right() - 1.0), (screen.bottom() - 70.0).max(screen.center().y));
                raw.events.push(Event::PointerMoved(at));
                wheel(&mut raw.events, egui::vec2(0.0, -hidden));
                raw.events.push(Event::PointerGone);
            }
        }
        for e in &raw.events {
            match e {
                Event::PointerButton { button: PointerButton::Primary, pressed: true, pos, .. } => {
                    self.press = Some((*pos, self.now, false));
                    self.tap = None;
                }
                Event::PointerMoved(p) => {
                    if let Some((at, _, moved)) = &mut self.press {
                        *moved |= at.distance(*p) > TAP;
                    }
                }
                Event::PointerButton { button: PointerButton::Primary, pressed: false, pos, .. } => {
                    if let Some((at, since, moved)) = self.press.take()
                        && !moved
                        && at.distance(*pos) <= TAP
                        && self.now - since < 0.8
                    {
                        self.tap = Some(Tap { at: *pos, seen: false, focus: ctx.memory(|m| m.focused()), clicked: None, area: None, had_cursor: false, passes: 0 });
                    }
                }
                _ => {}
            }
        }
    }

    fn output_hook(&mut self, ctx: &egui::Context, output: &mut egui::FullOutput) {
        let had_cursor = std::mem::replace(&mut self.had_cursor, output.platform_output.ime.is_some());
        self.cursor = output.platform_output.ime.map(|i| i.cursor_rect);
        if let Some(t) = &mut self.tap
            && !t.seen
        {
            // What the tap hit, and whether text was being edited when it came, in the tap's own pass.
            (t.seen, t.clicked, t.had_cursor) = (true, ctx.interaction_snapshot(|s| s.clicked), had_cursor);
            t.area = t.clicked.and_then(|id| ctx.read_response(id)).map(|r| r.rect);
        }
        let Some(ime) = &output.platform_output.ime else {
            (self.on, self.up) = (false, false);
            match &mut self.tap {
                Some(t) if t.passes < 2 => {
                    // A tap can start editing (a cell, the formula bar) whose field takes the focus a
                    // pass or two later. Run them now: the keyboard comes up only while the tap is handled.
                    t.passes += 1;
                    output.platform_output.request_discard_reasons.push(egui::RepaintCause::new_reason("phone keyboard: a tap may start editing"));
                }
                _ => self.tap = None,
            }
            return;
        };
        let active = active_element();
        let focused = active.as_deref() == Some("INPUT");
        // Put away with the keyboard's ✓, which leaves the focus on the page. (A finger lifted
        // off the canvas moves the focus to it, and egui moves it back to its text field.)
        if self.on && self.up && !focused && active.as_deref() != Some("CANVAS") {
            self.on = false;
        }
        if !self.on
            && let Some(t) = self.tap
        {
            // The finger tapped what takes the typing: a text field or a document's page, which egui
            // gives the focus (or a field that opens in what it tapped: a cell, the formula bar), or
            // the text being edited (in its field, or near its cursor), or a text tool's new text,
            // whose cursor comes up right where the finger is (a field that takes the focus by itself,
            // in a dialog, has its cursor elsewhere).
            let focus = ctx.memory(|m| m.focused());
            let inside = |area: egui::Rect| focus.and_then(|id| ctx.read_response(id)).is_some_and(|f| area.expand(4.0).contains_rect(f.rect));
            let opened = focus != t.focus && t.area.is_some_and(inside);
            let field = focus.is_some() && (t.clicked == focus || opened);
            let text = if t.had_cursor {
                ime.rect.contains(t.at) || ime.cursor_rect.expand(32.0).contains(t.at)
            } else {
                ime.cursor_rect.expand(16.0).contains(t.at)
            };
            if field || text {
                (self.on, self.up) = (true, false);
            }
            self.tap = None;
        }
        if self.on {
            self.up |= focused;
        } else {
            output.platform_output.ime = None;
        }
    }
}

#[derive(Clone, Copy)]
struct Tap {
    at: egui::Pos2,
    /// Its pass has ended: `clicked` and `had_cursor` are known.
    seen: bool,
    /// The widget with egui's focus before it.
    focus: Option<egui::Id>,
    /// The widget it clicked, and where that is.
    clicked: Option<egui::Id>,
    area: Option<egui::Rect>,
    /// Text was being edited before it.
    had_cursor: bool,
    /// The passes run after its own, for a field that takes the focus late.
    passes: u8,
}

/// The tag of the page element with the focus: egui's text field (INPUT, which brings up the
/// keyboard), its canvas, or the page itself.
fn active_element() -> Option<String> {
    web_sys::window().and_then(|w| w.document()).and_then(|d| d.active_element()).map(|e| e.tag_name())
}

/// A phone or tablet: the main pointer is a finger.
fn coarse() -> bool {
    static COARSE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *COARSE.get_or_init(|| web_sys::window().and_then(|w| w.match_media("(pointer: coarse)").ok().flatten()).is_some_and(|m| m.matches()))
}

#[derive(Default)]
struct Gesture {
    touches: std::collections::BTreeMap<u64, egui::Pos2>,
    /// A finger's press, held back in case a second finger joins it (or, with swipes, until it
    /// is clearly a tap, a long press or a swipe).
    held: Vec<egui::Event>,
    held_since: Option<f64>,
    held_at: Option<egui::Pos2>,
    /// A one-finger swipe being turned into scrolling: where the finger was last.
    swipe: Option<egui::Pos2>,
    /// Two or more fingers are down: the pointer sits the gesture out until all are up.
    multi: bool,
    /// Where the pointer is pressed, once the press has gone through to the app.
    down: Option<egui::Pos2>,
    /// Fingers are scrolling (a swipe, or two fingers): their recent steps, for the speed to
    /// coast on when they lift, and where they are.
    steps: std::collections::VecDeque<(f64, egui::Vec2)>,
    at: egui::Pos2,
    /// Coasting after the fingers lift, as phone lists do: the speed (points per second).
    coast: Option<egui::Vec2>,
    /// The finger now down stopped a coast: tapping with it only stops the scrolling.
    stopper: bool,
    time: f64,
    /// While two or more fingers are down: where egui last saw each (see [`Gesture::steady`]),
    /// how far they were spread then (points from their centre), and a pinch under way: where
    /// egui saw them when it started, and their spread then.
    seen: std::collections::BTreeMap<u64, egui::Pos2>,
    spread: f32,
    pinch: Option<(std::collections::BTreeMap<u64, egui::Pos2>, f32)>,
}

fn centroid(t: &std::collections::BTreeMap<u64, egui::Pos2>) -> egui::Pos2 {
    let sum = t.values().fold(egui::Vec2::ZERO, |s, p| s + p.to_vec2());
    (sum / t.len().max(1) as f32).to_pos2()
}

/// How far the fingers are from their centre, on average (points).
fn spread(t: &std::collections::BTreeMap<u64, egui::Pos2>) -> f32 {
    let c = centroid(t);
    t.values().map(|p| p.distance(c)).sum::<f32>() / t.len().max(1) as f32
}

/// Coasting slows to a third in about half a second, as on iOS.
const COAST_FADE: f32 = 0.45;

impl Gesture {
    /// Scrolls by `delta` (points), under `at`.
    fn scroll(&mut self, events: &mut Vec<egui::Event>, at: egui::Pos2, delta: egui::Vec2, now: f64) {
        wheel(events, delta);
        self.at = at;
        self.steps.push_back((now, delta));
        while self.steps.front().is_some_and(|(t, _)| now - t > 0.1) {
            self.steps.pop_front();
        }
    }

    /// The scrolling fingers lift: coast on at their speed over the last tenth of a second, unless
    /// they had stopped.
    fn lift(&mut self, now: f64) {
        let steps = std::mem::take(&mut self.steps);
        let recent: Vec<_> = steps.iter().filter(|(t, _)| now - t <= 0.1).collect();
        if let (Some((first, _)), Some((last, _))) = (recent.first(), recent.last())
            && now - last < 0.05
        {
            let v = recent.iter().fold(egui::Vec2::ZERO, |s, (_, d)| s + *d) / ((now - first) as f32 + 1.0 / 60.0);
            if v.length() > 200.0 {
                self.coast = Some(v * (8000.0 / v.length()).min(1.0));
            }
        }
    }

    /// Fingers moving together never keep quite the same distance or angle, and egui zooms (or
    /// turns) at each change, which the apps then do instead of scrolling: the page lags the
    /// fingers and jitters. So egui sees the fingers stand still until they spread or close by a
    /// clear margin; from then on it sees them spread and close as they do (a pinch), never turn.
    fn steady(&mut self, events: &mut [egui::Event], keys_before: &[u64]) {
        let s = spread(&self.touches);
        if !self.touches.keys().copied().eq(keys_before.iter().copied()) {
            // A finger came down or lifted: measure from here.
            for (id, p) in &self.touches {
                self.seen.entry(*id).or_insert(*p);
            }
            (self.spread, self.pinch) = (s, None);
        } else if self.pinch.is_none() && self.touches.len() >= 2 && (s - self.spread).abs() > (0.1 * self.spread).max(6.0) {
            self.pinch = Some((self.seen.clone(), s));
        }
        if let Some((base, s0)) = &self.pinch {
            let c = centroid(base);
            for (id, b) in base {
                if self.touches.contains_key(id) {
                    self.seen.insert(*id, c + (*b - c) * (s / s0));
                }
            }
        }
        for e in events.iter_mut() {
            if let egui::Event::Touch { id, pos, .. } = e
                && let Some(p) = self.seen.get(&id.0)
            {
                *pos = *p;
            }
        }
        self.seen.retain(|id, _| self.touches.contains_key(id));
    }

    /// Coasts on for one frame, or stops when a finger comes down.
    fn coast(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput, now: f64) {
        let Some(v) = self.coast else { return };
        if raw.events.iter().any(|e| matches!(e, egui::Event::Touch { phase: egui::TouchPhase::Start, .. })) {
            self.coast = None;
            self.stopper = true;
            return;
        }
        let dt = (now - self.time).clamp(0.0, 0.05) as f32;
        raw.events.push(egui::Event::PointerMoved(self.at));
        wheel(&mut raw.events, v * dt);
        let v = v * (-dt / COAST_FADE).exp();
        if v.length() < 30.0 {
            self.coast = None;
            raw.events.push(egui::Event::PointerGone);
        } else {
            self.coast = Some(v);
            ctx.request_repaint();
        }
    }
}

/// Scrolls by `delta` (points) with wheel events of under 8 points each: egui and the apps ease
/// bigger wheel steps in over a tenth of a second (a mouse wheel's notches), which would leave the
/// page trailing the finger. Small steps they take at once.
fn wheel(events: &mut Vec<egui::Event>, delta: egui::Vec2) {
    let n = (delta.length() / 7.5).ceil().max(1.0);
    for _ in 0..n as usize {
        events.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: delta / n, phase: egui::TouchPhase::Move, source: egui::MouseWheelSource::Unknown, modifiers: Default::default() });
    }
}

thread_local! {
    static GESTURE: std::cell::RefCell<Gesture> = Default::default();
}

/// How long a finger's press waits for a second finger (seconds).
const HOLD: f64 = 0.09;
/// With swipes: a finger held this long without moving presses (then drags what is under it).
const LONG_PRESS: f64 = 0.35;
/// With swipes: a finger that moves this far (points) before then swipes.
const SLOP: f32 = 10.0;

/// Two fingers moving together scroll (sent on as wheel scrolling, which pans the canvas or list
/// under them), and the tool under the first finger never sees them: a finger's press waits
/// [`HOLD`] for a second finger before it reaches the app. egui's pinch zoom still sees the touches.
pub fn two_finger_pan(ctx: &egui::Context, raw: &mut egui::RawInput) {
    gestures(ctx, raw, false);
}

/// As [`two_finger_pan`], and one finger swipes too (scrolls), as in phone apps: a tap still taps,
/// and a long press, then a drag, drags what is under the finger.
pub fn swipe_scroll(ctx: &egui::Context, raw: &mut egui::RawInput) {
    gestures(ctx, raw, true);
}

fn gestures(ctx: &egui::Context, raw: &mut egui::RawInput, swipes: bool) {
    use egui::{Event, PointerButton};
    if !coarse() {
        return;
    }
    let is_pointer = |e: &Event| matches!(e, Event::PointerMoved(_) | Event::PointerButton { button: PointerButton::Primary, .. });
    let now = raw.time.unwrap_or(0.0);
    GESTURE.with_borrow_mut(|g| {
        g.coast(ctx, raw, now);
        g.time = now;
        let (before, keys_before) = (centroid(&g.touches), g.touches.keys().copied().collect::<Vec<_>>());
        for e in &raw.events {
            if let Event::Touch { id, phase, pos, .. } = e {
                match phase {
                    egui::TouchPhase::Start | egui::TouchPhase::Move => {
                        g.touches.insert(id.0, *pos);
                    }
                    egui::TouchPhase::End | egui::TouchPhase::Cancel => {
                        g.touches.remove(&id.0);
                    }
                }
            }
        }
        if g.touches.len() >= 2 && !g.multi {
            g.multi = true;
            g.held.clear();
            (g.held_since, g.held_at, g.swipe, g.stopper) = (None, None, None, false);
            (g.seen, g.spread, g.pinch) = (g.touches.clone(), spread(&g.touches), None);
            // The press already went through (the second finger came late): let it go where it
            // is, after a nudge, so it ends as a drag rather than a tap on what lies under it.
            if let Some(p) = g.down.take() {
                raw.events.retain(|e| !is_pointer(e));
                raw.events.push(Event::PointerMoved(p + egui::vec2(8.0, 0.0)));
                raw.events.push(Event::PointerMoved(p));
                raw.events.push(Event::PointerButton { pos: p, button: PointerButton::Primary, pressed: false, modifiers: Default::default() });
                return;
            }
        }
        if g.multi {
            raw.events.retain(|e| !is_pointer(e));
            g.steady(&mut raw.events, &keys_before);
            if g.touches.len() >= 2 {
                // The pointer hovers between the fingers, so what lies under them scrolls.
                let c = centroid(&g.touches);
                raw.events.push(Event::PointerMoved(c));
                let delta = c - before;
                if g.touches.keys().copied().eq(keys_before) && delta != egui::Vec2::ZERO {
                    g.scroll(&mut raw.events, c, delta, now);
                }
            }
            if g.touches.is_empty() {
                g.multi = false;
                g.lift(now);
            }
            return;
        }
        // A swipe under way: the pointer hovers along and the finger's moves scroll.
        if let Some(mut last) = g.swipe {
            let mut ended = g.touches.is_empty();
            let mut events = Vec::new();
            for e in std::mem::take(&mut raw.events) {
                match e {
                    Event::PointerMoved(p) => {
                        events.push(Event::PointerMoved(p));
                        if p != last {
                            g.scroll(&mut events, p, p - last, now);
                        }
                        last = p;
                    }
                    Event::PointerButton { button: PointerButton::Primary, pressed, .. } => ended |= !pressed,
                    other => events.push(other),
                }
            }
            raw.events = events;
            g.swipe = (!ended).then_some(last);
            if ended {
                g.lift(now);
            }
            return;
        }
        if g.held_since.is_none()
            && let Some(pos) = raw.events.iter().find_map(|e| match e {
                Event::PointerButton { button: PointerButton::Primary, pressed: true, pos, .. } => Some(*pos),
                _ => None,
            })
        {
            (g.held_since, g.held_at) = (Some(now), Some(pos));
        }
        if let Some(since) = g.held_since {
            let (pointer, rest): (Vec<Event>, Vec<Event>) = std::mem::take(&mut raw.events).into_iter().partition(|e| is_pointer(e));
            g.held.extend(pointer);
            raw.events = rest;
            let released = g.held.iter().any(|e| matches!(e, Event::PointerButton { button: PointerButton::Primary, pressed: false, .. }));
            let start = g.held_at.unwrap_or_default();
            let moved_to = g.held.iter().rev().find_map(|e| if let Event::PointerMoved(p) = e { Some(*p) } else { None });
            let moved = moved_to.is_some_and(|p| p.distance(start) > SLOP);
            if swipes
                && !released
                && let Some(p) = moved_to.filter(|_| moved)
            {
                // A swipe: scroll as far as the finger has gone; the app never sees a press.
                g.held.clear();
                (g.held_since, g.held_at, g.swipe, g.stopper) = (None, None, Some(p), false);
                raw.events.push(Event::PointerMoved(p));
                g.scroll(&mut raw.events, p, p - start, now);
                return;
            }
            let wait = if swipes { LONG_PRESS } else { HOLD };
            if released && g.stopper {
                // The tap that stopped a coast does nothing else.
                g.held.clear();
                (g.held_since, g.held_at, g.stopper) = (None, None, false);
            } else if released || moved || now - since >= wait {
                // Without swipes, a finger already on its way is one finger: it drags at once.
                let mut events = std::mem::take(&mut g.held);
                events.append(&mut raw.events);
                raw.events = events;
                (g.held_since, g.held_at, g.stopper) = (None, None, false);
            } else {
                // Meanwhile the pointer hovers where the finger went down, so the press, when it
                // goes through, starts from there and what it drags moves the whole way.
                raw.events.push(Event::PointerMoved(start));
                ctx.request_repaint_after(std::time::Duration::from_secs_f64((wait - (now - since)).max(0.01)));
            }
        }
        for e in &raw.events {
            match e {
                Event::PointerButton { button: PointerButton::Primary, pressed, pos, .. } => g.down = pressed.then_some(*pos),
                Event::PointerMoved(p) if g.down.is_some() => g.down = Some(*p),
                _ => {}
            }
        }
    });
}
