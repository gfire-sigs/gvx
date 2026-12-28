// The picture of the panel: the universe is in the cube of gvx, and the fabric of space lifts the
// cube into the hexagon. The lengths are CSS pixels.
//
// A move draws about 60 pictures in a second. So the cells and the stars exist only one time,
// because new objects for each picture need much memory in the browser.

const width = 360;
const height = 262;
const middle = 210; // the x of the cube
const ground = 205; // the y of the flat fabric
const half = 27; // half an edge of the cube
const gap = 2; // the space between the fabric and the cube
export const travel = 86; // the way from the lift 0 to the lift 1
const lines = 19; // the lines of the fabric on each side of the cube
const cell = 11; // the space between two lines
const frame = 79; // the radius of the hexagon

const back = '#09090b';
const cold = [74, 74, 85]; // the colors of the fabric on the ground and at the cube
const hot = [147, 197, 253];
const cobalt = [37, 99, 235];

const clamp = v => Math.min(1, Math.max(0, v));
const color = ([r, g, b], alpha = 1) => `rgba(${r},${g},${b},${alpha})`;
const blend = (a, b, part) => a.map((v, i) => Math.round(v + (b[i] - v) * part));

// project returns the place of a point of the space in the picture. z is the height.
const project = (x, y, z) => [middle + (x - y) * Math.cos(Math.PI / 6), ground + (x + y) / 2 - z];

// center returns the y of the center of the cube.
export const center = lift => ground - lift * travel - gap - half;

// hexagon returns the corners of a hexagon around the cube at the lift 1.
const hexagon = radius => [0, 1, 2, 3, 4, 5].map(k =>
  [middle + radius * Math.sin(k * Math.PI / 3), center(1) - radius * Math.cos(k * Math.PI / 3)]);

// rise returns the height of the fabric at a point for the lift 1, as a part of the way.
const rise = (x, y) => {
  const away = Math.hypot(Math.max(0, Math.abs(x) - half), Math.max(0, Math.abs(y) - half));
  return 1 / (1 + (away / half) ** 2) ** 1.15;
};

// The cells of the fabric, from the back to the front.
const cells = [];
for (let row = -2 * lines; row < 2 * lines - 1; row++) {
  for (let i = Math.max(-lines, row - lines + 1); i < Math.min(lines, row + lines + 1); i++) {
    const j = row - i;
    const x = (i + .5) * cell, y = (j + .5) * cell;
    const near = clamp((236 - Math.hypot(x - y, (x + y) * .9)) / 196); // the fabric ends in the dark
    if (!near) continue;
    const corners = [[i, j], [i + 1, j], [i + 1, j + 1], [i, j + 1]].map(([a, b]) => {
      const [left, top] = project(a * cell, b * cell, 0);
      return { left, top, way: travel * rise(a * cell, b * cell) };
    });
    cells.push({ near, heat: rise(x, y), corners });
  }
}

// The colors of the fabric from cold to hot.
const shades = Array.from({ length: 129 }, (_, i) => color(blend(cold, hot, i / 128), .8 + .2 * i / 128));

// random returns the next number from 0 to 1. The universe is the same each time.
let seed = 612;
const random = () => (seed = seed * 48271 % 2147483647) / 2147483647;

// A star has the angle and the radius of its place in the galaxy, its height above the disc, its
// size, and its light. The galaxy has the radius 1.
const stars = Array.from({ length: 1100 }, (_, i) => {
  const bell = random() + random() + random() - 1.5;
  const near = random() + random() + random() - 1.5;
  const angle = random() * 2 * Math.PI;
  if (i % 10 < 6) { // in one of the two arms
    const radius = .14 + .86 * random() ** .8;
    const arm = (i % 2) * Math.PI + 4.6 * Math.log(radius / .14) / Math.log(7);
    return { angle: arm + bell * .42, radius, above: near * .05, size: .24 + random() ** 4 * .84, light: .35 + .65 * random() };
  }
  if (i % 10 < 8) { // between the arms
    return { angle, radius: random() ** .5, above: near * .06, size: .2 + random() ** 5 * .64, light: .15 + .45 * random() };
  }
  return { angle, radius: Math.abs(bell) * .2, above: near * .11, size: .24 + random() * .32, light: .5 + .5 * random() };
});

// The axes of the galaxy in the picture: two in its disc, and one across it.
const [across, along, beside] = (() => {
  const unit = v => v.map(x => x / Math.hypot(...v));
  const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
  const n = unit([.42, .05, 1]), u = unit(cross(n, [0, 1, 0]));
  const [x, y] = project(0, 0, 0);
  return [n, u, cross(n, u)].map(axis => project(...axis)).map(([a, b]) => [(a - x) * half * 1.12, (b - y) * half * 1.12]);
})();

// Scene draws the picture. It draws only when the cube moves.
export class Scene {
  // moved gets the y of the center of the cube after each move.
  constructor(canvas, moved) {
    this.canvas = canvas;
    this.pen = canvas.getContext('2d');
    this.moved = moved;
    this.lift = 0; // from 0 on the ground to 1 in the hexagon
    this.light = 0; // from 0 to 1
    this.turn = 0; // the angle of the galaxy
    this.fit();
  }

  // fit gives the canvas the pixels of the monitor, and again on each other monitor.
  fit() {
    this.canvas.width = Math.round(width * devicePixelRatio);
    this.canvas.height = Math.round(height * devicePixelRatio);
    this.pen.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
    this.set(this.lift, this.light);
    matchMedia(`(resolution: ${devicePixelRatio}dppx)`).addEventListener('change', () => this.fit(), { once: true });
  }

  // set puts the cube at a lift at once.
  set(lift, light = this.light) {
    this.turn += (clamp(lift) - this.lift) * 1.6;
    this.lift = clamp(lift);
    this.light = light;
    this.draw();
    this.moved(center(this.lift));
  }

  // go moves the cube to a lift. It does nothing when the cube is there or on its way.
  go(lift, light) {
    const goal = `${lift} ${light}`;
    if (this.goal === goal) return;
    this.stop();
    this.goal = goal;
    const from = { lift: this.lift, light: this.light, time: performance.now() };
    const time = 400 + 700 * Math.abs(lift - from.lift);
    const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    const step = now => {
      const t = still ? 1 : clamp((now - from.time) / time);
      const part = t < .5 ? 8 * t ** 4 : 1 - 8 * (1 - t) ** 4; // slow at both ends, because the load is heavy
      this.set(from.lift + (lift - from.lift) * part, from.light + (light - from.light) * part);
      if (t < 1) this.frame = requestAnimationFrame(step);
    };
    this.frame = requestAnimationFrame(step);
  }

  // stop ends a move of go.
  stop() {
    cancelAnimationFrame(this.frame);
    this.goal = null;
  }

  draw() {
    this.pen.clearRect(0, 0, width, height);
    this.pen.lineJoin = this.pen.lineCap = 'round';
    this.drawFrame();
    this.drawFabric();
    this.drawCube();
  }

  // path starts a line through points.
  path(points, closed) {
    this.pen.beginPath();
    for (const [x, y] of points) this.pen.lineTo(x, y);
    if (closed) this.pen.closePath();
  }

  line(...points) {
    this.path(points);
    this.pen.stroke();
  }

  area(points, fill) {
    this.path(points, true);
    this.pen.fillStyle = fill;
    this.pen.fill();
  }

  // drawFrame draws the hexagon. It shines while a cube with light is in it.
  drawFrame() {
    const { pen } = this;
    const shade = blend(cold, hot, clamp(this.lift * 10 - 9) * this.light);
    pen.lineWidth = .8;
    pen.setLineDash([3, 4]);
    pen.strokeStyle = color(shade, .55);
    for (const corner of hexagon(frame)) this.line([middle, center(1)], corner);
    pen.setLineDash([]);
    for (const [radius, alpha] of [[frame, .95], [frame - 5, .5]]) {
      pen.strokeStyle = color(shade, alpha);
      this.path(hexagon(radius), true);
      pen.stroke();
    }
    pen.strokeStyle = color(shade, .9);
    const outer = hexagon(frame + 8);
    outer.forEach((corner, i) => {
      const [before, after] = [outer[(i + 5) % 6], outer[(i + 1) % 6]].map(next =>
        [corner[0] + (next[0] - corner[0]) * .14, corner[1] + (next[1] - corner[1]) * .14]);
      this.line(before, corner, after);
    });
  }

  // drawFabric draws the cells from the back to the front, so a near cell covers a far one.
  drawFabric() {
    const { pen, lift } = this;
    pen.lineWidth = .8;
    pen.fillStyle = back;
    for (const { near, heat, corners } of cells) {
      pen.beginPath();
      for (const { left, top, way } of corners) pen.lineTo(left, top - lift * way);
      pen.closePath();
      pen.globalAlpha = near;
      pen.fill();
      pen.strokeStyle = shades[Math.round((lift * heat) ** .8 * 128)];
      pen.stroke();
    }
    pen.globalAlpha = 1;
  }

  drawCube() {
    const { pen, light } = this;
    const low = this.lift * travel + gap;
    const floor = [[-half, -half], [half, -half], [half, half], [-half, half]];
    const [, right, front, left] = floor.map(([x, y]) => project(x, y, low));
    const [far, upperRight, upperFront, upperLeft] = floor.map(([x, y]) => project(x, y, low + 2 * half));
    const outline = [far, upperRight, right, front, left, upperLeft];
    this.area(outline, '#070b18');
    this.area([far, upperRight, upperFront, upperLeft], 'rgba(51,65,85,.4)');
    this.area([upperLeft, upperFront, front, left], color(cobalt, .12 + .23 * light));
    this.area([upperFront, upperRight, right, front], 'rgba(30,41,59,.4)');
    this.drawGalaxy(low + half);
    pen.lineWidth = 1.4;
    pen.strokeStyle = color(blend(cold, hot, .25 + .75 * light));
    this.path(outline, true);
    pen.stroke();
    this.line(upperLeft, upperFront, upperRight);
    this.line(upperFront, front);
  }

  // drawGalaxy draws the stars around the height z. The inner stars turn faster.
  drawGalaxy(z) {
    const { pen, turn } = this;
    const shine = .3 + .7 * this.light;
    const [x, y] = project(0, 0, z);
    pen.fillStyle = '#fff';
    for (const [radius, alpha] of [[14, .06], [9, .1], [5, .22], [2.5, .8]]) { // the glow of the core
      pen.globalAlpha = alpha * shine;
      pen.beginPath();
      pen.ellipse(x, y, radius, radius * .64, -.32, 0, 7);
      pen.fill();
    }
    for (const { angle, radius, above, size, light } of stars) {
      const now = angle + turn * (1.35 - radius * .6);
      const a = Math.cos(now) * radius, b = Math.sin(now) * radius;
      pen.globalAlpha = light * shine;
      pen.beginPath();
      pen.arc(x + a * along[0] + b * beside[0] + above * across[0],
        y + a * along[1] + b * beside[1] + above * across[1], size, 0, 7);
      pen.fill();
    }
    pen.globalAlpha = 1;
  }
}
