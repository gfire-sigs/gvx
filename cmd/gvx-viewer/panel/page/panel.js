// The script of the control panel, see ../server.go. The server gives the view of the panel as
// lines of JSON. A button sends its value and the fields of its form.

import { listen } from './microphone.js';
import { Scene, center, travel } from './scene.js';

// Each mode has its word, the lift of the cube, and its light.
const modes = {
  starting: ['Starting', .34, .5],
  ready: ['Running', 1, 1],
  paused: ['Paused', 0, .55],
  foreign: ['Not Android', 1, 0],
  lost: ['Offline', 0, 0],
  ended: ['Closed', 0, 0],
};

const find = selector => document.querySelector(selector);
const lever = find('.lever');
const record = find('[value=Record]');
const [word, time] = record.querySelectorAll('span span');
const microphone = find('[value=Microphone]');
const reportTime = find('[name=report] span span');
const route = find('[value=Route]');
const [routeWord, part] = route.querySelectorAll('span span');
const file = find('[type=file]');
const level = find('[name=level]');
const groups = document.querySelectorAll('fieldset');
const sleep = time => new Promise(done => setTimeout(done, time));

const scene = new Scene(find('canvas'), y => { lever.style.top = `${y}px`; });
const rail = find('.rail').style;
rail.top = `${center(1)}px`;
rail.height = `${travel}px`;

// The address has the key for the first request. The history of the browser can keep the
// address, so the server gives another key for the other requests. The state of the page keeps
// the key for a reload, also in a browser that stores no data.
let key = location.hash.slice(1) || history.state;
history.replaceState(key, '', '/');

const ask = (path, { headers, ...options } = {}) =>
  fetch(path, { ...options, headers: { ...headers, Authorization: `Bearer ${key}` } });

// write gives an element a text. The same text has no effect, so a screen reader is quiet.
function write(element, text) {
  if (element.textContent !== text) element.textContent = text;
}

// The view.

let view = { mode: '', on: [] };
let focus = null; // the element that had the focus when its group went off

function show(next) {
  const before = view.mode;
  view = next;
  write(find('h1'), modes[view.mode][0]);
  write(find('.reason'), view.mode === 'lost' ? view.state : '');
  write(find('.status'), view.file ? view.status.replace(view.file, view.file.split(/[\\/]/).pop()) : view.status);
  find('.status').title = view.file;
  write(lever, view.sandbox);
  record.dataset.text = view.record;
  write(word, view.record);
  microphone.ariaPressed = Boolean(view.microphone);
  route.dataset.text = view.route;
  write(routeWord, view.route);
  write(part, view.route === 'Stop' ? ` ${view.played}%` : '');
  for (const b of document.querySelectorAll('[name=profile] button')) {
    b.ariaPressed = [`Profile ${view.profile}`, `Posture ${view.posture}`].includes(b.value);
  }
  find('.sizes').hidden = view.posture;
  find('.postures').hidden = !view.posture;
  count();
  for (const group of groups) turn(group, view.on.includes(group.name));
  const usable = view.on.includes('sandbox');
  if (drag && !usable) drag = null;
  // During its own action, the lever stays where the user left it.
  if (!drag && (usable || view.mode !== before)) settle();
}

// turn turns a group of controls on or off. An element gets its focus back after an action.
function turn(group, on) {
  if (on !== group.disabled) return;
  if (!on && group.contains(document.activeElement)) focus = document.activeElement;
  group.disabled = !on;
  if (!on || !group.contains(focus)) return;
  if (document.activeElement === document.body) focus.focus({ preventScroll: true });
  focus = null;
}

// count shows the time while a recording or a bug report runs. The time is not in the name of the
// button, because a screen reader would say it each second.
let clock = 0;
function count() {
  clearTimeout(clock);
  let next = 0;
  for (const [element, start] of [[time, view.began], [reportTime, view.report]]) {
    let text = '';
    if (start) {
      const past = Math.max(0, Date.now() - Date.parse(start)), seconds = Math.floor(past / 1000);
      text = ` ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
      next = Math.min(next || 1000, 1000 - past % 1000);
    }
    element.textContent = text;
  }
  if (next) clock = setTimeout(count, next);
}

// The connection.

const patience = 3000; // the server also waits 3 s for the next request of a page
let lost = 0; // the time when the connection ended
let moved = false; // the server moved the window
let placing = false; // the window does not have its size yet

// receive takes one line of the view.
function receive(line) {
  lost = 0;
  if (line.key) history.replaceState(key = line.key, '');
  if (line.title) { // the server finds the window by this title
    document.title = line.title;
    moved = true;
    return;
  }
  document.title = 'Android controls';
  if (line.at) place(line.at);
  else if (!placing) document.body.classList.remove('hidden');
  show(line);
}

// place gives the page its size, shows it, and then moves the window, because a browser keeps a
// large window on the screen. One step can be wrong, because the page knows its zoom only nearly.
// A difference of 2 can stay, because a browser rounds each step.
//
// The window gets its size some time after a step, and the next step must wait for this. A browser
// can also refuse the size, so all steps together have 1 s.
async function place({ x, y, w, h }) {
  const page = document.documentElement; // without its scroll bar
  placing = true;
  // While another window covers the page, the page does not know its size, and it gets no frame.
  // At its place, the window can be visible.
  if (document.hidden && !moved) moveTo(x, y);
  // Some browsers deliver frames to a minimized window. Its dimensions
  // aren't usable until the page becomes visible.
  while (document.hidden) {
    await new Promise(resolve => document.addEventListener('visibilitychange', resolve, { once: true }));
  }
  await new Promise(requestAnimationFrame);
  const end = performance.now() + 1000;
  while (performance.now() < end) {
    const width = page.clientWidth, height = innerHeight;
    if (Math.abs(w - width) <= 2 && Math.abs(h - height) <= 2) break;
    const inner = innerWidth;
    if (inner === 0) {
      await sleep(20);
      continue;
    }
    // A scrollbar can change the viewport while the previous resize is
    // still pending. Wait for the window itself before applying another delta.
    const beforeW = outerWidth, beforeH = outerHeight;
    const zoom = beforeW / inner;
    resizeBy((w - width) * zoom, (h - height) * zoom);
    do await sleep(20); while (performance.now() < end && outerWidth === beforeW && outerHeight === beforeH);
  }
  placing = false;
  document.body.classList.remove('hidden');
  if (!moved) moveTo(x, y);
}

// follow shows each line of the view. It returns true at the end of the panel, and false at the
// end of the connection.
async function follow() {
  const reply = await ask('/view');
  if (!reply.ok) return true;
  const reader = reply.body.pipeThrough(new TextDecoderStream()).getReader();
  for (let text = ''; ;) {
    const { done, value } = await reader.read();
    if (done) return false;
    const lines = (text + value).split('\n');
    text = lines.pop();
    for (const line of lines.map(l => JSON.parse(l))) {
      if (line.end) return true;
      receive(line);
    }
  }
}

async function run() {
  while (!await follow().catch(() => false)) {
    const now = performance.now();
    if (!lost) lost = now; // a hidden page has slow timers, so the first try is at once
    else if (now - lost < patience) await sleep(300);
    else break;
  }
  document.body.classList.remove('hidden');
  show({ mode: 'ended', posture: view.posture, status: 'You can close this window.', file: '', on: [], record: 'Record', route: 'Play a route', sandbox: 'Pause' });
  close(); // a browser can refuse this
}

// The controls.

function press(button) {
  const fields = button.form ? Object.fromEntries(new FormData(button.form)) : {};
  const body = JSON.stringify({ ...fields, button: button.value });
  return ask('/press', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }).catch(settle);
}

// speak gives Android the voice of the user. The press turns the microphone of Android on. When the
// server does not take the voice any more, the page closes the microphone of the user.
let speaks = false;
async function speak() {
  if (speaks) return;
  speaks = true;
  try {
    const voice = await listen();
    await press(microphone);
    await voice(async body => (await ask('/microphone', { method: 'POST', body })).status === 204);
  } catch {
    write(find('.status'), 'Microphone: the browser gives no microphone');
  }
  speaks = false;
}

document.addEventListener('submit', event => event.preventDefault());
document.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (button === route && view.route !== 'Stop') file.click();
  else if (button === microphone && !view.microphone) speak();
  else if (button && button !== lever) press(button);
});

file.addEventListener('change', () => {
  const [body] = file.files, speed = file.form.elements.speed.value;
  if (body) ask(`/route?speed=${speed}`, { method: 'POST', body }).catch(settle);
  file.value = ''; // the same file gives another change
});

function showLevel() {
  level.style.setProperty('--level', `${level.value}%`);
  write(find('output'), `${level.value}%`);
}
level.addEventListener('input', showLevel);
showLevel();

// The lever moves the cube. A click pauses or continues the sandbox, and so does a drag across
// the half of the way.

let drag = null; // the drag that goes on: the start and the lift at the start
let dragged = false; // the next click belongs to a drag

const settle = () => scene.go(modes[view.mode][1], modes[view.mode][2]);

lever.addEventListener('pointerdown', event => {
  if (event.button || lever.matches(':disabled')) return;
  lever.setPointerCapture(event.pointerId);
  scene.stop();
  drag = { y: event.clientY, lift: scene.lift };
  dragged = false;
});

lever.addEventListener('pointermove', event => {
  if (!drag) return;
  const way = drag.y - event.clientY;
  dragged ||= Math.abs(way) > 3;
  if (dragged) scene.set(drag.lift + way / travel);
});

function release() {
  if (!drag) return;
  drag = null;
  const paused = view.mode === 'paused';
  const up = scene.lift > (paused ? 1 : modes[view.mode][1]) / 2;
  if (dragged && up === paused) press(lever);
  else settle();
}
lever.addEventListener('pointerup', release);
lever.addEventListener('pointercancel', () => {
  if (!drag) return;
  drag = null;
  dragged = false;
  settle();
});
lever.addEventListener('click', event => {
  if (!dragged || !event.detail) press(lever); // a click of the keyboard has the detail 0
  dragged = false;
});

run();
