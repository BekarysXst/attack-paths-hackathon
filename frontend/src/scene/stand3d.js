// @ts-nocheck: описание для TypeScript лежит в stand3d.d.ts
// Объёмный макет стенда: узлы, пути атаки, щиты и приманка. Не знает, что опасно: только рисует переданное.
import * as THREE from 'three';
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { mergeGeometries } from 'three/addons/utils/BufferGeometryUtils.js';
import { Line2 } from 'three/addons/lines/Line2.js';
import { LineGeometry } from 'three/addons/lines/LineGeometry.js';
import { LineMaterial } from 'three/addons/lines/LineMaterial.js';

const V = (x, y, z) => new THREE.Vector3(x, y, z);
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const ease = (t) => 1 - (1 - t) ** 3;
const { clamp, lerp } = THREE.MathUtils;

const INK = '#1d202b', GRAPHITE = '#2b2f3d', SLATE = '#454b5c', STEEL = '#8d95a5', ALU = '#d6dae2', PAPER = '#eceef3';
const RED = '#d92d20', GOLD = '#d99a1c', OK = '#0b7a4b';
/** Площадки: слева направо, сверху — высота верхней грани. */
const USER = { x0: -8.45, x1: 0.56, top: 0 }, CORE = { x0: 0.66, x1: 8.85, top: 0.2 }, DEPTH = 5.45;
const ground = (x) => lerp(USER.top, CORE.top, clamp((x - 0.5) / 0.2, 0, 1));

/** Собирает мелкие детали в одну сетку с цветом в вершинах: узел рисуется за три-четыре вызова. */
function kit() {
  const parts = { solid: [], metal: [], lit: [] }, wires = [];
  const place = (geo, [x, y, z], [rx, ry, rz], frame) => {
    const m = new THREE.Matrix4().compose(V(x, y, z), new THREE.Quaternion().setFromEuler(new THREE.Euler(rx, ry, rz)), V(1, 1, 1));
    if (frame) m.premultiply(frame);
    return geo.applyMatrix4(m);
  };
  const paint = (geo, color) => {
    const c = new THREE.Color(color), n = geo.attributes.position.count, a = new Float32Array(n * 3);
    for (let i = 0; i < n; i += 1) c.toArray(a, i * 3);
    geo.setAttribute('color', new THREE.BufferAttribute(a, 3));
    return geo;
  };
  const add = (geo, color, pos, { kind = 'solid', rot = [0, 0, 0], frame } = {}) => {
    const g = paint(place(geo.index ? geo.toNonIndexed() : geo, pos, rot, frame), color);
    for (const k of Object.keys(g.attributes)) if (!['position', 'normal', 'color'].includes(k)) g.deleteAttribute(k);
    parts[kind].push(g);
  };
  const wire = (geo, color, pos, { rot = [0, 0, 0], frame } = {}) => wires.push(paint(place(geo, pos, rot, frame), color));
  return {
    add, wire,
    box(w, h, d, color, pos, { bevel = 0.022, edge, ...rest } = {}) {
      add(bevel ? new RoundedBoxGeometry(w, h, d, 1, Math.min(bevel, w / 2, h / 2, d / 2)) : new THREE.BoxGeometry(w, h, d), color, pos, rest);
      if (edge) wire(new THREE.EdgesGeometry(new THREE.BoxGeometry(w, h, d)), edge, pos, rest);
    },
    cyl(r, h, color, pos, { r2 = r, seg = 56, edge, ...rest } = {}) {
      add(new THREE.CylinderGeometry(r2, r, h, seg), color, pos, rest);
      if (edge) wire(new THREE.EdgesGeometry(new THREE.CylinderGeometry(r2, r, h, seg, 1), 40), edge, pos, rest);
    },
    build(group, mats) {
      for (const [k, list] of Object.entries(parts)) if (list.length) {
        const o = new THREE.Mesh(mergeGeometries(list), mats[k]);
        o.castShadow = o.receiveShadow = k !== 'lit';
        group.add(o);
        list.forEach((g) => g.dispose());
      }
      if (wires.length) group.add(new THREE.LineSegments(mergeGeometries(wires), mats.wire));
      return group;
    },
  };
}

const MODELS = {
  ws(k) {
    const f = new THREE.Matrix4().compose(V(0, 1.06, -0.3), new THREE.Quaternion().setFromEuler(new THREE.Euler(-0.1, 0, 0)), V(1, 1, 1));
    const lit = { kind: 'lit', bevel: 0, frame: f };
    k.box(1.78, 1.06, 0.07, INK, [0, 0, 0], { frame: f, edge: '#5d6476' });
    k.box(1.7, 0.94, 0.012, '#141a2c', [0, 0.025, 0.038], lit);
    k.box(1.7, 0.07, 0.006, '#2a3350', [0, 0.46, 0.046], lit);
    k.box(0.34, 0.87, 0.006, '#1c2440', [-0.68, -0.01, 0.046], lit);
    for (let i = 0; i < 5; i += 1) k.box(0.2, 0.028, 0.006, i === 1 ? '#8c9bff' : '#46527c', [-0.68, 0.32 - i * 0.11, 0.052], lit);
    k.box(0.98, 0.5, 0.006, '#26304f', [0.15, 0.12, 0.046], lit);
    k.box(0.98, 0.07, 0.006, '#5b6cf0', [0.15, 0.335, 0.052], lit);
    for (let i = 0; i < 4; i += 1) k.box([0.72, 0.5, 0.62, 0.36][i], 0.03, 0.006, '#aab6e6', [0.15 - (0.8 - [0.72, 0.5, 0.62, 0.36][i]) / 2, 0.24 - i * 0.09, 0.052], lit);
    k.box(0.46, 0.2, 0.006, '#26304f', [-0.11, -0.3, 0.046], lit); k.box(0.46, 0.2, 0.006, '#26304f', [0.41, -0.3, 0.046], lit);
    k.box(0.12, 0.5, 0.07, ALU, [0, 0.4, -0.38], { kind: 'metal' });
    k.box(0.66, 0.035, 0.42, ALU, [0, 0.15, -0.34], { kind: 'metal', edge: '#8c93a3' });
    k.box(1.3, 0.05, 0.42, GRAPHITE, [-0.12, 0.16, 0.5], { edge: '#565d70' });
    for (let r = 0; r < 4; r += 1) for (let c = 0; c < 13; c += 1) if (r < 3 || c < 3 || c > 8) k.box(0.074, 0.024, 0.074, SLATE, [-0.69 + c * 0.095, 0.195, 0.36 + r * 0.094], { bevel: 0 });
    k.box(0.36, 0.024, 0.074, SLATE, [-0.215, 0.195, 0.642], { bevel: 0 });
    k.box(0.17, 0.07, 0.27, GRAPHITE, [0.76, 0.17, 0.5], { bevel: 0.034 });
  },
  web(k) {
    const f = new THREE.Matrix4().compose(V(0, 0.96, -0.1), new THREE.Quaternion().setFromEuler(new THREE.Euler(-0.14, 0, 0)), V(1, 1, 1));
    const lit = { kind: 'lit', bevel: 0, frame: f };
    k.box(1.84, 1.26, 0.09, GRAPHITE, [0, 0, 0], { frame: f, edge: '#6a7185' });
    k.box(1.76, 1.18, 0.01, '#f7f8fb', [0, 0, 0.048], lit);
    k.box(1.76, 0.18, 0.008, '#272b39', [0, 0.5, 0.054], lit);
    ['#e0584c', '#d9a03a', '#3aa676'].forEach((c, i) => k.cyl(0.028, 0.008, c, [-0.79 + i * 0.085, 0.5, 0.06], { ...lit, seg: 20, rot: [Math.PI / 2, 0, 0] }));
    k.box(1.02, 0.09, 0.006, '#434a5e', [0.1, 0.5, 0.06], lit);
    k.box(1.6, 0.4, 0.006, '#4338ca', [0, 0.16, 0.056], lit);
    k.box(0.68, 0.06, 0.006, '#ffffff', [-0.38, 0.24, 0.062], lit); k.box(0.48, 0.035, 0.006, '#b7b1f5', [-0.48, 0.145, 0.062], lit); k.box(0.24, 0.07, 0.006, '#ffffff', [-0.6, 0.045, 0.062], lit);
    k.box(0.52, 0.28, 0.006, '#7a70e6', [0.46, 0.16, 0.062], lit);
    [-0.545, 0, 0.545].forEach((x) => { k.box(0.5, 0.36, 0.006, '#e3e6ee', [x, -0.31, 0.056], lit); k.box(0.34, 0.035, 0.006, '#6b7285', [x - 0.04, -0.23, 0.062], lit); k.box(0.4, 0.025, 0.006, '#b3b9c7', [x - 0.01, -0.31, 0.062], lit); k.box(0.28, 0.025, 0.006, '#b3b9c7', [x - 0.07, -0.375, 0.062], lit); });
    k.box(0.9, 0.2, 0.1, ALU, [0, 0.26, -0.06], { kind: 'metal' });
    k.box(1.2, 0.045, 0.56, ALU, [0, 0.155, -0.05], { kind: 'metal', edge: '#8c93a3' });
  },
  dev(k) {
    k.box(1.78, 0.06, 1.16, ALU, [0, 0.165, 0.28], { kind: 'metal', edge: '#8c93a3' });
    k.box(1.56, 0.008, 0.54, INK, [0, 0.196, 0.1], { bevel: 0 });
    for (let r = 0; r < 5; r += 1) for (let c = 0; c < 14; c += 1) if (r < 4 || c < 3 || c > 9) k.box(0.086, 0.016, 0.08, SLATE, [-0.7 + c * 0.1077, 0.206, -0.1 + r * 0.1], { bevel: 0 });
    k.box(0.68, 0.016, 0.08, SLATE, [-0.06, 0.206, 0.3], { bevel: 0 });
    k.box(0.56, 0.006, 0.32, STEEL, [0, 0.196, 0.62], { bevel: 0, kind: 'metal' });
    const f = new THREE.Matrix4().compose(V(0, 0.76, -0.43), new THREE.Quaternion().setFromEuler(new THREE.Euler(-0.2, 0, 0)), V(1, 1, 1));
    const lit = { kind: 'lit', bevel: 0, frame: f };
    k.box(1.78, 1.16, 0.045, GRAPHITE, [0, 0, 0], { frame: f, edge: '#6a7185' });
    k.box(1.68, 1.04, 0.008, '#10131e', [0, 0.02, 0.025], lit);
    k.box(1.68, 0.08, 0.006, '#232838', [0, 0.5, 0.03], lit); k.box(0.3, 0.08, 0.006, '#3a4160', [-0.6, 0.5, 0.034], lit);
    [[['#c586f0', 0.18], ['#8fb4ff', 0.34]], [['#5c6480', 0.1], ['#7fd1b0', 0.42], ['#dfe4f3', 0.2]], [['#5c6480', 0.1], ['#e2b066', 0.3]], [['#5c6480', 0.2], ['#8fb4ff', 0.26], ['#7fd1b0', 0.3]], [['#5c6480', 0.2], ['#dfe4f3', 0.5]], [['#5c6480', 0.1], ['#c586f0', 0.16]], [['#8fb4ff', 0.24], ['#dfe4f3', 0.14]]]
      .forEach((row, r) => { let x = -0.6; k.box(0.05, 0.03, 0.004, '#4a5168', [-0.76, 0.37 - r * 0.12, 0.032], lit); row.forEach(([c, w]) => { if (c !== '#5c6480') k.box(w, 0.036, 0.004, c, [x + w / 2, 0.37 - r * 0.12, 0.032], lit); x += w + 0.05; }); });
  },
  app(k) {
    for (let i = 0; i < 3; i += 1) {
      const y = 0.37 + i * 0.5, z = 0.61;
      k.box(1.5, 0.45, 1.2, i === 1 ? STEEL : ALU, [0, y, 0], { kind: 'metal', edge: '#e4e7ee' });
      k.box(1.42, 0.37, 0.03, INK, [0, y, z], { bevel: 0.01 });
      for (let b = 0; b < 4; b += 1) { k.box(0.2, 0.28, 0.03, SLATE, [-0.56 + b * 0.225, y, z + 0.018], { bevel: 0.008 }); k.box(0.13, 0.016, 0.01, ALU, [-0.56 + b * 0.225, y - 0.09, z + 0.036], { bevel: 0 }); }
      for (let s = 0; s < 5; s += 1) k.box(0.2, 0.018, 0.012, '#0d0f16', [0.43, y + 0.1 - s * 0.05, z + 0.018], { bevel: 0 });
      k.box(0.04, 0.04, 0.01, '#3ddc97', [0.62, y + 0.09, z + 0.02], { kind: 'lit', bevel: 0 }); k.box(0.04, 0.04, 0.01, '#8c9bff', [0.62, y + 0.01, z + 0.02], { kind: 'lit', bevel: 0 });
      for (let s = 0; s < 7; s += 1) if (i === 2) k.box(0.9, 0.006, 0.035, '#6b7285', [0, y + 0.226, -0.36 + s * 0.12], { bevel: 0 });
    }
  },
  bak(k) {
    k.box(1.6, 1.46, 1.16, '#bcc2cd', [0, 0.92, 0], { kind: 'metal', bevel: 0.04, edge: '#e4e7ee' });
    [-0.62, 0.62].forEach((x) => k.box(0.2, 0.08, 0.9, INK, [x, 0.16, 0], { bevel: 0.01 }));
    k.box(1.4, 1.26, 0.05, INK, [0, 0.92, 0.575], { bevel: 0.01 });
    k.box(1.32, 1.18, 0.07, '#5a6173', [0, 0.92, 0.595], { kind: 'metal', edge: '#9aa2b2' });
    [0.55, 1.29].forEach((y) => k.cyl(0.045, 0.24, ALU, [-0.7, y, 0.62], { kind: 'metal', seg: 20 }));
    k.cyl(0.34, 0.05, INK, [0.1, 0.92, 0.645], { rot: [Math.PI / 2, 0, 0] });
    k.add(new THREE.TorusGeometry(0.27, 0.028, 10, 48), '#e4e7ee', [0.1, 0.92, 0.74], { kind: 'metal' });
    for (let i = 0; i < 3; i += 1) k.box(0.54, 0.035, 0.035, '#e4e7ee', [0.1, 0.92, 0.74], { kind: 'metal', bevel: 0.01, rot: [0, 0, (i * Math.PI) / 3] });
    k.cyl(0.075, 0.14, ALU, [0.1, 0.92, 0.72], { kind: 'metal', seg: 28, rot: [Math.PI / 2, 0, 0] });
    k.box(0.22, 0.12, 0.02, INK, [0.44, 1.36, 0.636], { bevel: 0.006 }); k.box(0.12, 0.03, 0.01, '#3ddc97', [0.44, 1.36, 0.65], { kind: 'lit', bevel: 0 });
  },
  db(k) {
    k.cyl(1.04, 0.07, INK, [0, 0.16, 0]);
    for (let i = 0; i < 3; i += 1) {
      const y = 0.44 + i * 0.53;
      k.cyl(0.95, 0.4, ALU, [0, y, 0], { kind: 'metal', edge: '#f4f5f8' });
      k.cyl(0.89, 0.14, INK, [0, y + 0.26, 0]);
      for (let s = 0; s < 3; s += 1) k.box(0.05, 0.05, 0.02, s ? '#6b7285' : '#3ddc97', [Math.sin(0.5 + s * 0.12) * 0.95, y, Math.cos(0.5 + s * 0.12) * 0.95], { kind: 'lit', bevel: 0, rot: [0, 0.5 + s * 0.12, 0] });
    }
    k.cyl(0.95, 0.08, ALU, [0, 1.81, 0], { kind: 'metal', edge: '#f4f5f8' });
    k.cyl(0.72, 0.012, STEEL, [0, 1.856, 0], { kind: 'metal', edge: '#f4f5f8' });
  },
  plain(k) {
    for (let i = 0; i < 2; i += 1) { k.box(1.5, 0.6, 1.2, ALU, [0, 0.45 + i * 0.66, 0], { kind: 'metal', edge: '#e4e7ee' }); k.box(1.36, 0.46, 0.03, INK, [0, 0.45 + i * 0.66, 0.61], { bevel: 0.01 }); }
  },
};

const slabShape = (x0, x1, z0, z1, r) => {
  const s = new THREE.Shape();
  s.moveTo(x0 + r, z0); s.lineTo(x1 - r, z0); s.absarc(x1 - r, z0 + r, r, -Math.PI / 2, 0); s.lineTo(x1, z1 - r); s.absarc(x1 - r, z1 - r, r, 0, Math.PI / 2);
  s.lineTo(x0 + r, z1); s.absarc(x0 + r, z1 - r, r, Math.PI / 2, Math.PI); s.lineTo(x0, z0 + r); s.absarc(x0 + r, z0 + r, r, Math.PI, Math.PI * 1.5);
  return s;
};
/** Плита со скруглёнными углами и узкой фаской, верхняя грань на высоте top. */
const slab = (x0, x1, z0, z1, top, h, r, b = 0.03) => {
  const g = new THREE.ExtrudeGeometry(slabShape(x0 + b, x1 - b, z0 + b, z1 - b, r), { depth: h - 2 * b, bevelSize: b, bevelThickness: b, bevelSegments: 1, curveSegments: 6 });
  return g.rotateX(Math.PI / 2).translate(0, top - b, 0);
};
const outline = (x0, x1, z0, z1, y, r) => {
  const p = slabShape(x0, x1, z0, z1, r).getPoints(6), out = [];
  p.forEach((a, i) => { const b = p[(i + 1) % p.length]; out.push(V(a.x, y, a.y), V(b.x, y, b.y)); });
  return new THREE.BufferGeometry().setFromPoints(out);
};

/** Линия пути: плоская лента, вся форма (обводка, пунктир, шевроны, наконечник) считается в шейдере и не мылится. */
const RIBBON = 0.34;
const ribbonMaterial = (color, extra) => new THREE.ShaderMaterial({
  transparent: true, depthWrite: false, side: THREE.DoubleSide,
  uniforms: { color: { value: new THREE.Color(color) }, opacity: { value: 1 }, wide: { value: 0.062 }, flow: { value: 0 }, flowAmp: { value: 0 }, reveal: { value: 1e4 }, trail: { value: 1e4 }, dash: { value: 0 }, plain: { value: 0 }, ...extra },
  vertexShader: 'attribute vec4 run; varying vec4 r; void main(){ r = run; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }',
  fragmentShader: `
    uniform vec3 color; uniform float opacity, wide, flow, flowAmp, reveal, trail, dash, plain; varying vec4 r;
    void main() {
      float u = r.x, d = abs(r.y), fromStart = u - r.z, s = r.w - u;
      float aa = 0.75 * length(vec2(dFdx(r.y), dFdy(r.y)));
      float headL = plain > 0.5 ? 0.0 : 0.24 + wide * 2.4, headW = 0.07 + wide * 1.5;
      float body = max(max(d - wide, headL * 0.7 - s), -fromStart);
      if (dash > 0.0) body = max(body, abs(mod(u, dash) - dash * 0.5) - dash * 0.31);
      float tip = plain > 0.5 ? 1.0 : max((d - s * headW / headL) * 0.88, s - headL + 0.09 * (1.0 - d / headW));
      float sdf = min(body, tip), rim = plain > 0.5 ? 0.0 : 0.034;
      float fill = 1.0 - smoothstep(-aa, aa, sdf), cover = 1.0 - smoothstep(-aa, aa, sdf - rim);
      float inside = step(0.35, fromStart) * step(headL + 0.3, s) * (1.0 - plain) * step(dash, 0.0);
      float chevron = (1.0 - smoothstep(0.022, 0.022 + aa * 1.5, abs(mod(u, 1.1) - 0.55 + d))) * inside;
      float pulse = smoothstep(0.72, 1.0, fract((u - flow) / 3.4)) * flowAmp * (1.0 - smoothstep(wide * 0.42 - aa, wide * 0.42 + aa, d)) * step(headL * 0.8, s) * (1.0 - plain);
      vec3 c = mix(vec3(1.0), color, fill * (1.0 - max(chevron * 0.95, pulse * 0.95)));
      float a = cover * opacity * (1.0 - smoothstep(reveal - aa, reveal + aa, u)) * (u > trail ? 0.38 : 1.0);
      if (a < 0.004) discard;
      gl_FragColor = vec4(c, a);
      #include <colorspace_fragment>
    }`,
});

/** Ломаная со скруглёнными поворотами, идущая по площадкам; t — доля длины. */
function makeRoute(flat) {
  const p = [];
  flat.forEach((q, i) => {
    const b = flat[i - 1];
    if (b) for (const x of b[0] < q[0] ? [0.5, 0.7] : [0.7, 0.5]) if ((b[0] - x) * (q[0] - x) < 0) p.push(V(x, 0, lerp(b[1], q[1], (x - b[0]) / (q[0] - b[0]))));
    p.push(V(q[0], 0, q[1]));
  });
  p.forEach((q) => { q.y = ground(q.x) + 0.035; });
  const at = [0];
  for (let i = 1; i < p.length; i += 1) at.push(at[i - 1] + p[i].distanceTo(p[i - 1]));
  const length = at.at(-1);
  return { p, at, length, getPoint(t) { const s = clamp(t, 0, 1) * length; let i = 1; while (i < at.length - 1 && at[i] < s) i += 1; return p[i - 1].clone().lerp(p[i], (s - at[i - 1]) / Math.max(1e-6, at[i] - at[i - 1])); } };
}
const corner = (out, a, m, b, radius) => {
  const la = Math.hypot(m[0] - a[0], m[1] - a[1]), lb = Math.hypot(b[0] - m[0], b[1] - m[1]), r = Math.min(radius, la / 2, lb / 2);
  const s = [m[0] + ((a[0] - m[0]) / (la || 1)) * r, m[1] + ((a[1] - m[1]) / (la || 1)) * r], e = [m[0] + ((b[0] - m[0]) / (lb || 1)) * r, m[1] + ((b[1] - m[1]) / (lb || 1)) * r];
  // Четверть окружности: центр напротив вершины угла.
  const c = [s[0] + e[0] - m[0], s[1] + e[1] - m[1]];
  for (let i = 0; i <= 18; i += 1) { const w = (i / 18) * (Math.PI / 2), k = Math.sin(w), q = Math.cos(w); out.push([c[0] + (s[0] - c[0]) * q + (e[0] - c[0]) * k, c[1] + (s[1] - c[1]) * q + (e[1] - c[1]) * k]); }
};

export function createStand(host, { nodes, onPick, onHover = () => {}, onLost = () => {} }) {
  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.setPixelRatio(1); // размер буфера задаём сами в экранных точках: так картинка не растягивается
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFShadowMap;
  renderer.shadowMap.autoUpdate = false; // тени пересчитываем, только когда что-то сдвинулось
  const gl = renderer.getContext();
  const software = /swiftshader|llvmpipe|software|basic render/i.test(String(gl.getParameter(gl.getExtension('WEBGL_debug_renderer_info')?.UNMASKED_RENDERER_WEBGL ?? gl.RENDERER)));
  renderer.toneMapping = THREE.NeutralToneMapping;
  renderer.toneMappingExposure = 1;
  const el = renderer.domElement;
  el.className = 'stage';
  host.append(el);
  el.addEventListener('webglcontextlost', (e) => { e.preventDefault(); onLost(); });
  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  overlay.style.visibility = 'hidden'; // до первого кадра подписям негде стоять
  host.append(overlay);

  const scene = new THREE.Scene();
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.03).texture;
  scene.environmentIntensity = 0.5;
  const sun = new THREE.DirectionalLight('#ffffff', 2.3);
  sun.position.set(-7, 15, 7);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  Object.assign(sun.shadow.camera, { left: -10.5, right: 10.5, top: 8.5, bottom: -8.5, near: 4, far: 30 });
  sun.shadow.bias = -0.0005;
  sun.shadow.normalBias = 0.02;
  sun.shadow.radius = 1.4;
  scene.add(sun);

  const mats = {
    solid: new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.62, metalness: 0 }),
    metal: new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.36, metalness: 0.55 }),
    lit: new THREE.MeshBasicMaterial({ vertexColors: true, toneMapped: false }),
    wire: new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.75, toneMapped: false }),
  };
  const canvasTexture = (w, h, draw) => {
    const c = document.createElement('canvas'); c.width = w; c.height = h; draw(c.getContext('2d'));
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = Math.min(16, renderer.capabilities.getMaxAnisotropy());
    return t;
  };
  const flat = (w, d, x, y, z) => new THREE.PlaneGeometry(w, d).rotateX(-Math.PI / 2).translate(x, y, z);

  // Мягкая подложка вместо второй карты теней: одна текстура на пол и на контактные тени плиток.
  const blur = canvasTexture(256, 256, (c) => { c.filter = 'blur(20px)'; c.fillStyle = '#000'; c.fillRect(48, 48, 160, 160); });
  const shade = (list, opacity, order) => { const o = new THREE.Mesh(mergeGeometries(list), new THREE.MeshBasicMaterial({ map: blur, color: '#0d1020', transparent: true, opacity, depthWrite: false, toneMapped: false })); o.renderOrder = order; scene.add(o); return o; };
  shade([flat(27.5, 17.6, 0.5, -0.86, 0.7)], 0.42, -2);

  // Две сети: светлая площадка и тёмный зал ядра на ступень выше.
  {
    const k = kit(), g = new THREE.Group();
    k.add(slab(USER.x0, USER.x1, -DEPTH, DEPTH, USER.top, 0.6, 0.16), '#d3d7e1', [0, 0, 0]);
    k.add(slab(CORE.x0, CORE.x1, -DEPTH, DEPTH, CORE.top, 0.8, 0.16), '#1b1e29', [0, 0, 0]);
    k.add(slab(USER.x0 + 0.12, CORE.x1 - 0.12, -DEPTH + 0.12, DEPTH - 0.12, -0.6, 0.2, 0.12), '#0f1119', [0, 0, 0]);
    k.wire(outline(USER.x0 + 0.03, USER.x1 - 0.03, -DEPTH + 0.03, DEPTH - 0.03, USER.top + 0.002, 0.16), '#ffffff', [0, 0, 0]);
    k.wire(outline(CORE.x0 + 0.03, CORE.x1 - 0.03, -DEPTH + 0.03, DEPTH - 0.03, CORE.top + 0.002, 0.16), '#6a7187', [0, 0, 0]);
    for (const [zone, thin, mark] of [[USER, '#c3c8d4', '#8f97a8'], [CORE, '#2a2f3e', '#596077']]) {
      const x0 = zone.x0 + 0.35, x1 = zone.x1 - 0.35, z1 = DEPTH - 0.35, y = zone.top + 0.006, fine = [], cross = [];
      const nx = Math.round(x1 - x0), nz = Math.round(z1 * 2), X = (i) => lerp(x0, x1, i / nx), Z = (i) => lerp(-z1, z1, i / nz);
      for (let i = 0; i <= nx; i += 1) fine.push(V(X(i), y, -z1), V(X(i), y, z1));
      for (let i = 0; i <= nz; i += 1) fine.push(V(x0, y, Z(i)), V(x1, y, Z(i)));
      for (let i = 0; i <= nx; i += 2) for (let j = 0; j <= nz; j += 2) cross.push(V(X(i) - 0.09, y + 0.002, Z(j)), V(X(i) + 0.09, y + 0.002, Z(j)), V(X(i), y + 0.002, Z(j) - 0.09), V(X(i), y + 0.002, Z(j) + 0.09));
      k.wire(new THREE.BufferGeometry().setFromPoints(fine), thin, [0, 0, 0]);
      k.wire(new THREE.BufferGeometry().setFromPoints(cross), mark, [0, 0, 0]);
    }
    scene.add(k.build(g, mats));
  }
  // Названия сетей на площадках.
  const titles = new THREE.Group();
  scene.add(titles);
  const title = (text, color, x, y, right) => {
    const h = 0.43, px = 128;
    const c = document.createElement('canvas').getContext('2d'), font = `600 ${px * 0.62}px "Onest Variable", "Segoe UI", sans-serif`;
    c.font = font; const w = Math.ceil(c.measureText(text).width) + 16;
    const map = canvasTexture(w, px, (q) => { q.font = font; q.fillStyle = color; q.textBaseline = 'middle'; q.fillText(text, 8, px / 2); });
    const wide = (w / px) * h;
    titles.add(new THREE.Mesh(flat(wide, h, right ? x - wide / 2 : x + wide / 2, y + 0.012, DEPTH - 0.66), new THREE.MeshBasicMaterial({ map, transparent: true, depthWrite: false, toneMapped: false })));
  };
  const drawTitles = () => {
    titles.children.forEach((o) => { o.geometry.dispose(); o.material.map.dispose(); o.material.dispose(); }); titles.clear();
    title('Пользовательская сеть', '#3b4153', USER.x0 + 0.42, USER.top, false);
    title('Сеть ядра', '#c9cedb', CORE.x1 - 0.42, CORE.top, true);
    wake();
  };

  const N = {}, targets = [], contact = [];
  const ringMat = new THREE.MeshBasicMaterial({ color: RED, toneMapped: false });
  for (const n of nodes) {
    const g = new THREE.Group(), core = n.x > 1, y = core ? CORE.top : USER.top, goal = n.id === 'db', half = goal ? 1.5 : 1.28;
    g.position.set(n.x, y, n.z);
    const halo = new THREE.Mesh(slab(-half - 0.09, half + 0.09, -half - 0.09, half + 0.09, 0.06, 0.05, 0.12, 0.01), new THREE.MeshBasicMaterial({ color: RED, transparent: true, opacity: 0, toneMapped: false }));
    g.add(halo);
    const tile = kit();
    tile.add(slab(-half, half, -half, half, 0.13, 0.13, 0.08, 0.02), core ? '#343949' : '#f1f2f6', [0, 0, 0]);
    tile.wire(outline(-half + 0.02, half - 0.02, -half + 0.02, half - 0.02, 0.132, 0.08), core ? '#747c93' : '#ffffff', [0, 0, 0]);
    tile.wire(outline(-half + 0.12, half - 0.12, -half + 0.12, half - 0.12, 0.134, 0.04), core ? '#4b5266' : '#cfd3dd', [0, 0, 0]);
    tile.build(g, mats);
    const model = new THREE.Group(), k = kit(), scale = goal ? 1.06 : 1.18;
    (MODELS[n.id] ?? MODELS.plain)(k); k.build(model, mats);
    model.scale.setScalar(scale); model.position.y = 0.13 - 0.125 * scale;
    if (goal) for (let i = 0; i < 3; i += 1) { const r = new THREE.Mesh(new THREE.CylinderGeometry(0.925, 0.925, 0.075, 64, 1, true), ringMat); r.position.y = 0.705 + i * 0.53; model.add(r); }
    g.add(model);
    const zone = new THREE.Mesh(new THREE.BoxGeometry(half * 2, 1.9, half * 1.7)); // простая фигура для мыши
    zone.position.y = 0.95; zone.visible = false; zone.userData.pick = ['node', n.id]; g.add(zone); targets.push(zone);
    contact.push(flat(half * 3.1, half * 3.1, n.x + 0.06, y + 0.01, n.z + 0.08));
    const label = document.createElement('button');
    label.type = 'button';
    label.className = 'tag';
    label.dataset.node = n.id;
    label.append(document.createElement('b'), document.createElement('small'));
    label.children[0].textContent = n.name;
    label.children[1].textContent = n.sub;
    label.onclick = () => onPick('node', n.id);
    overlay.append(label);
    scene.add(g);
    N[n.id] = { ...n, g, halo, label, half, y, lift: 0, hot: 0, hotTo: 0, at: V(n.x, y, n.z + half + 0.62) };
  }
  shade(contact, 0.5, -1);

  // Тревога: рамка вокруг зала ядра.
  const border = slabShape(CORE.x0 + 0.03, CORE.x1 - 0.03, -DEPTH + 0.03, DEPTH - 0.03, 0.16);
  border.holes.push(slabShape(CORE.x0 + 0.13, CORE.x1 - 0.13, -DEPTH + 0.13, DEPTH - 0.13, 0.1));
  const alarmFrame = new THREE.Mesh(new THREE.ShapeGeometry(border, 6).rotateX(Math.PI / 2), new THREE.MeshBasicMaterial({ color: '#ff3b2e', transparent: true, depthWrite: false, side: THREE.DoubleSide, toneMapped: false }));
  alarmFrame.position.y = CORE.top + 0.015; alarmFrame.visible = false; scene.add(alarmFrame);

  const world = new THREE.Group();
  scene.add(world);
  let lines = [], shields = [], decoy = null, state = {}, signature = '', mode = 'open', born = 0;

  // Разводка: у каждой линии свой вход и выход на грани узла, параллельные линии идут пучком и не пересекаются.
  const STEP = 0.3;
  const blocks = Object.values(N).map((n) => ({ id: n.id, x0: n.x - n.half - 0.42, x1: n.x + n.half + 0.42, z0: n.z - n.half - 0.3, z1: n.z + n.half + 1.15 }));
  const sideOf = (a, b) => { const A = N[a], B = N[b]; return Math.abs(B.x - A.x) - A.half - B.half > 0.7 ? 'x' : 'c'; };
  function layout(list) {
    const ports = {}, wires = list.map(({ a, b, order }) => ({ a, b, order, axis: sideOf(a, b) }));
    wires.forEach((w) => {
      // Узлы друг под другом соединяем скобкой сбоку: снизу у узла стоит подпись, она закрыла бы стрелку.
      const s = w.axis === 'x' ? Math.sign(N[w.b].x - N[w.a].x) : N[w.a].x > 0 ? -1 : 1;
      w.dir = s;
      (ports[`${w.a} ${s}`] ??= []).push([w, 'from', w.b]); (ports[`${w.b} ${w.axis === 'x' ? -s : s}`] ??= []).push([w, 'to', w.a]);
    });
    const rank = ([w, end]) => (w.axis === 'c' && end === 'to' ? -w.order : w.order);
    for (const side of Object.values(ports)) {
      side.sort((p, q) => N[p[2]].z - N[q[2]].z || rank(p) - rank(q));
      side.forEach(([w, end], i) => { w[end] = (i - (side.length - 1) / 2) * Math.min(STEP + 0.12, 1.9 / side.length); });
    }
    const pair = {};
    wires.forEach((w) => (pair[`${w.a}>${w.b}`] ??= []).push(w));
    for (const same of Object.values(pair)) same.sort((p, q) => p.order - q.order).forEach((w, i) => { w.slot = (i - (same.length - 1) / 2) * STEP; });
    return wires.map((w) => makeRoute(trace(w)));
  }
  function trace(w) {
    const A = N[w.a], B = N[w.b], s = [A.x + w.dir * (A.half + 0.05), A.z + w.from], jog = B.z + w.to - s[1];
    if (w.axis === 'c') {
      const e = [B.x + w.dir * (B.half + 0.12), B.z + w.to], out = [s];
      const m = (w.dir > 0 ? Math.max(s[0], e[0]) : Math.min(s[0], e[0])) + w.dir * (0.78 - Math.sign(jog) * w.slot);
      corner(out, s, [m, s[1]], [m, e[1]], 0.42); corner(out, [m, s[1]], [m, e[1]], e, clamp(Math.abs(e[0] - m) - 0.42, 0.16, 0.42)); out.push(e);
      return out;
    }
    const e = [B.x - w.dir * (B.half + 0.12), B.z + w.to], gap = Math.abs(e[0] - s[0]);
    const others = blocks.filter((o) => o.id !== w.a && o.id !== w.b);
    const hits = (p, q) => others.filter((o) => Math.max(p[0], q[0]) > o.x0 && Math.min(p[0], q[0]) < o.x1 && Math.max(p[1], q[1]) > o.z0 && Math.min(p[1], q[1]) < o.z1).length;
    let best = null;
    for (let i = 0; i <= 24; i += 1) {
      const t = lerp(Math.min(0.3, gap * 0.3), Math.max(gap - 0.68, gap * 0.45), i / 24), m = s[0] + w.dir * t;
      const cost = 10 * (hits(s, [m, s[1]]) + hits([m, s[1]], [m, e[1]]) + hits([m, e[1]], e)) + Math.abs(t - (gap - 0.4) / 2) * 0.1;
      if (!best || cost < best.cost) best = { cost, m };
    }
    const m = best.m - Math.sign(jog) * w.slot * w.dir, out = [s];
    if (Math.abs(jog) < 0.03) out.push(e);
    else if (Math.abs(jog) < 0.8) { const r = Math.min(0.42, gap / 2 - 0.2); for (let i = 0; i <= 16; i += 1) { const t = i / 16; out.push([m + w.dir * lerp(-r, r, t), s[1] + jog * t * t * (3 - 2 * t)]); } out.push(e); }
    else { corner(out, s, [m, s[1]], [m, e[1]], 0.42); corner(out, [m, s[1]], [m, e[1]], e, clamp(Math.abs(e[0] - m) - 0.42, 0.16, 0.42)); out.push(e); }
    return out;
  }
  function ribbon(routes) {
    const pos = [], run = [], index = [];
    let from = 0;
    for (const r of routes) {
      const base = pos.length / 3;
      r.from = from;
      r.p.forEach((p, i) => {
        const a = r.p[Math.max(0, i - 1)], b = r.p[Math.min(r.p.length - 1, i + 1)], dx = b.x - a.x, dz = b.z - a.z, l = Math.hypot(dx, dz) || 1;
        for (const k of [-1, 1]) { pos.push(p.x - (dz / l) * RIBBON * k, p.y, p.z + (dx / l) * RIBBON * k); run.push(from + r.at[i], RIBBON * k, from, from + r.length); }
        if (i) { const q = base + i * 2; index.push(q - 2, q - 1, q, q, q - 1, q + 1); }
      });
      from += r.length + 0.4;
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3)); g.setAttribute('run', new THREE.Float32BufferAttribute(run, 4)); g.setIndex(index);
    return g;
  }

  const free = (root) => root.traverse((c) => { c.geometry?.dispose(); if (c.material && c.userData.own) c.material.dispose(); });
  const dashMat = new LineMaterial({ color: GOLD, linewidth: 2.5, dashed: true, dashSize: 0.2, gapSize: 0.13, toneMapped: false });
  const goldMat = new THREE.MeshBasicMaterial({ color: GOLD, toneMapped: false });
  const whiteMat = new THREE.MeshBasicMaterial({ color: '#ffffff', toneMapped: false });
  const okMat = new THREE.MeshBasicMaterial({ color: OK, toneMapped: false });
  const inkMat = new THREE.MeshBasicMaterial({ color: INK, toneMapped: false });
  const stemMat = new THREE.MeshBasicMaterial({ color: '#7b8397', toneMapped: false });
  const shieldShape = (k) => { const s = new THREE.Shape(); s.moveTo(0, 0.7 * k); s.bezierCurveTo(0.2 * k, 0.58 * k, 0.4 * k, 0.5 * k, 0.58 * k, 0.48 * k); s.bezierCurveTo(0.6 * k, -0.1 * k, 0.4 * k, -0.5 * k, 0, -0.74 * k); s.bezierCurveTo(-0.4 * k, -0.5 * k, -0.6 * k, -0.1 * k, -0.58 * k, 0.48 * k); s.bezierCurveTo(-0.4 * k, 0.5 * k, -0.2 * k, 0.58 * k, 0, 0.7 * k); return s; };
  const checkShape = () => { const s = new THREE.Shape(); [[-0.3, -0.02], [-0.2, 0.08], [-0.07, -0.05], [0.22, 0.24], [0.32, 0.14], [-0.07, -0.25]].forEach(([x, y], i) => (i ? s.lineTo(x, y) : s.moveTo(x, y))); return s; };
  /** Знак на тонкой стойке: лицом к камере, основание стоит на площадке. */
  const pin = (height, layers) => {
    const o = new THREE.Group(), face = new THREE.Group(), stem = new THREE.Mesh(new THREE.CylinderGeometry(0.018, 0.018, height, 8), stemMat), foot = new THREE.Mesh(new THREE.CylinderGeometry(0.09, 0.09, 0.03, 24), stemMat);
    stem.position.y = height / 2; foot.position.y = 0.03; face.position.y = height;
    layers.forEach(([geo, m], i) => { const q = new THREE.Mesh(geo, m); q.position.z = i * 0.012; face.add(q); });
    o.add(stem, foot, face); o.userData.face = face;
    return o;
  };

  function rebuild(next) {
    lines.forEach((l) => l.badge?.remove());
    free(world); world.clear(); lines = []; shields = [];
    const known = (l) => l.edges.filter(([a, b]) => N[a] && N[b] && a !== b);
    // Перекрытые и живые линии разводятся вместе: новая линия не ложится поверх старой.
    const list = next.lines.flatMap((l, order) => known(l).map(([a, b]) => ({ a, b, order, id: l.id })));
    const routes = layout(list), shared = {};
    list.forEach((w) => { shared[`${w.a}>${w.b}`] = (shared[`${w.a}>${w.b}`] ?? 0) + 1; });
    for (const l of next.lines) {
      const edges = list.flatMap((w, i) => (w.id === l.id && next.lines[w.order] === l ? [{ a: w.a, b: w.b, curve: routes[i], many: shared[`${w.a}>${w.b}`] > 1 }] : []));
      if (!edges.length) continue;
      const m = ribbonMaterial(l.cut ? '#868da0' : l.color, l.cut ? { plain: { value: 1 }, dash: { value: 0.3 }, wide: { value: 0.026 } } : l.tentative ? { dash: { value: 0.36 } } : {});
      const mesh = new THREE.Mesh(ribbon(edges.map((e) => e.curve)), m);
      mesh.userData.own = true; mesh.userData.pick = ['line', l.id]; mesh.renderOrder = l.cut ? 1 : 2;
      const last = edges.at(-1).curve, item = { ...l, m, mesh, edges, length: last.from + last.length, fade: 1, fadeTo: 1, wide: 0.062, t0: born };
      if (!l.cut) {
        // Номер ставим на самое свободное место линии: подальше от узлов, подписей и других номеров.
        const taken = [...Object.values(N).flatMap((n) => [V(n.x, 0, n.z), V(n.x - 0.8, 0, n.z + n.half + 0.6), V(n.x + 0.8, 0, n.z + n.half + 0.6)]), ...lines.filter((x) => x.badgeAt).map((x) => x.badgeAt)];
        const room = ([e, k]) => { const q = e.curve.getPoint(k); return Math.min(2.2, ...taken.map((o) => Math.hypot(o.x - q.x, o.z - q.z))) - (e.many ? 0.7 : 0) - Math.abs(k - 0.45) * 0.5; };
        const places = edges.flatMap((e) => [0.2, 0.28, 0.36, 0.44, 0.52, 0.6, 0.68].map((k) => [e, k]));
        const [home, spot] = places.reduce((a, p) => (room(p) > room(a) ? p : a));
        const badge = document.createElement('button');
        badge.type = 'button'; badge.className = 'num'; badge.textContent = l.label; badge.style.setProperty('--c', l.color);
        badge.setAttribute('aria-label', `Путь ${l.label}`); badge.onclick = () => onPick('line', l.id);
        overlay.append(badge); item.badge = badge; item.badgeAt = home.curve.getPoint(spot);
      }
      world.add(mesh); lines.push(item);
    }
    // Ключ или пароль, взятый на одном узле и применённый с другого: тонкая золотая дуга пунктиром.
    for (const [a, b] of next.carries ?? []) {
      if (!N[a] || !N[b] || a === b) continue;
      const A = V(N[a].x, N[a].y + 1.7, N[a].z), B = V(N[b].x, N[b].y + 1.9, N[b].z), mid = A.clone().lerp(B, 0.5); mid.y += 1.1 + A.distanceTo(B) * 0.16;
      const c = new THREE.QuadraticBezierCurve3(A, mid, B), line = new Line2(new LineGeometry().setPositions(c.getSpacedPoints(48).flatMap((p) => [p.x, p.y, p.z])), dashMat);
      line.computeLineDistances();
      const tip = new THREE.Mesh(new THREE.ConeGeometry(0.085, 0.26, 20), goldMat);
      tip.position.copy(c.getPoint(1)); tip.quaternion.setFromUnitVectors(V(0, 1, 0), c.getTangent(1));
      world.add(line, tip);
    }
    const merged = new Map();
    for (const s of next.shields) {
      if (!N[s.a] || !N[s.b]) continue;
      const k = `${s.id}${s.b}`, m = merged.get(k) ?? { ...s, at: [] }, i = list.findIndex((w) => w.a === s.a && w.b === s.b);
      m.at.push(i < 0 ? V(N[s.b].x - N[s.b].half * 0.8, N[s.b].y + 0.1, N[s.b].z + N[s.b].half * 0.8) : routes[i].getPoint(1 - Math.min(0.5, 0.42 / routes[i].length))); merged.set(k, m);
    }
    [...merged.values()].forEach((s, i) => {
      const o = pin(0.98, [[new THREE.ShapeGeometry(shieldShape(0.72), 16), whiteMat], [new THREE.ShapeGeometry(shieldShape(0.62), 16), okMat], [new THREE.ShapeGeometry(checkShape()), whiteMat]]);
      o.position.copy(s.at.reduce((a, q) => a.add(q), V(0, 0, 0)).divideScalar(s.at.length));
      world.add(o); shields.push({ o, y: o.position.y, t0: performance.now() + i * 140, old: s.old });
    });
  }

  function setDecoy(id) {
    if (decoy) { scene.remove(decoy); free(decoy); targets.splice(targets.indexOf(decoy.userData.zone), 1); decoy = null; }
    if (!id || !N[id]) return;
    const key = new THREE.Shape(); key.absarc(-0.13, 0, 0.13, 0, Math.PI * 2);
    const hole = new THREE.Path(); hole.absarc(-0.13, 0, 0.065, 0, Math.PI * 2, true); key.holes.push(hole);
    const bar = new THREE.Shape(); [[-0.02, 0.03], [0.28, 0.03], [0.28, -0.12], [0.22, -0.12], [0.22, -0.03], [0.17, -0.03], [0.17, -0.1], [0.11, -0.1], [0.11, -0.03], [-0.02, -0.03]].forEach(([x, y], i) => (i ? bar.lineTo(x, y) : bar.moveTo(x, y)));
    decoy = pin(2.75, [[new THREE.CircleGeometry(0.43, 48), whiteMat], [new THREE.CircleGeometry(0.39, 48), inkMat], [new THREE.ShapeGeometry([key, bar], 24), goldMat]]);
    decoy.position.set(N[id].x + N[id].half * 0.78, N[id].y + 0.12, N[id].z - N[id].half * 0.78); decoy.userData.t0 = performance.now();
    const zone = new THREE.Mesh(new THREE.SphereGeometry(0.46, 12, 8)); zone.visible = false; zone.position.y = 2.75; zone.userData.pick = ['decoy', id];
    decoy.userData.zone = zone; decoy.add(zone); targets.push(zone); scene.add(decoy);
  }

  function set(next) {
    const shieldIds = (state.shields ?? []).map((s) => s.id + s.a);
    const sig = JSON.stringify([next.lines, next.carries, next.shields.map((s) => s.id + s.a)]);
    if (sig !== signature) {
      signature = sig; born = performance.now();
      if (play) stop();
      rebuild({ ...next, shields: next.shields.map((s) => ({ ...s, old: shieldIds.includes(s.id + s.a) })) });
    }
    if (next.decoy !== state.decoy) setDecoy(next.decoy);
    state = next; mode = next.mode;
    ringMat.color.set(mode === 'open' ? '#ff4335' : mode === 'closed' ? '#2fce8c' : mode === 'warn' ? '#f0a12b' : '#8c84ee');
    lines.forEach((l) => { l.fadeTo = !next.focus || l.cut || l.id === next.focus ? 1 : 0.16; l.wideTo = l.id === next.focus ? 0.082 : 0.062; l.badge?.classList.toggle('dim', l.fadeTo < 1); l.badge?.classList.toggle('on', l.id === next.focus); l.mesh.renderOrder = l.cut ? 1 : l.id === next.focus ? 3 : 2; });
    for (const n of Object.values(N)) { const off = (next.silent ?? []).includes(n.id); n.label.classList.toggle('silent', off); n.label.children[1].textContent = off ? 'не отвечает' : n.sub; }
    if (!play) mark(next.hot ?? []);
    resize();
    touch();
  }
  function mark(ids) { for (const n of Object.values(N)) { n.hotTo = ids.includes(n.id) ? 1 : 0; n.label.classList.toggle('hot', !!n.hotTo); } }

  // Проигрывание атаки по шагам.
  let play = null;
  const ghost = new THREE.Group(), ghostRing = new THREE.Mesh(new THREE.RingGeometry(0.9, 1, 48).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ color: RED, transparent: true, depthWrite: false, toneMapped: false }));
  {
    const disc = (r, m, y) => { const o = new THREE.Mesh(new THREE.CylinderGeometry(r, r, 0.05, 40), m); o.position.y = y; ghost.add(o); };
    disc(0.21, whiteMat, 0.03); disc(0.165, new THREE.MeshBasicMaterial({ color: RED, toneMapped: false }), 0.05);
    ghostRing.position.y = 0.03; ghost.add(ghostRing); ghost.traverse((o) => { o.renderOrder = 5; });
  }
  ghost.visible = false; scene.add(ghost);
  function run(id, onStep) {
    const line = lines.find((l) => l.id === id);
    if (!line) return false;
    play = { line, i: 0, t0: performance.now(), onStep, got: [line.edges[0].a] };
    mark(play.got); ghost.visible = true; onStep(0); touch(); return true;
  }
  function stop() { if (!play) return; play.line.m.uniforms.trail.value = 1e4; play = null; ghost.visible = false; mark(state.hot ?? []); touch(); }

  const camera = new THREE.PerspectiveCamera(26, 1, 4, 90);
  const look = V(0.35, 0.2, 0.1), lookAt = look.clone(), base = { yaw: -0.13, pitch: 0.92, dist: 30 }, cur = { yaw: -0.5, pitch: 0.5, dist: 44 }, drag = { yaw: 0, pitch: 0, on: false };
  let W = 0, H = 0, shift = 430, dpr = 1, device = null, scale = 1;
  const boxes = () => [...Object.values(N).map((n) => [n.label, n]), ...lines.filter((l) => l.badge).map((l) => [l.badge, l])];
  let measure = true;
  function fit() {
    const exact = device && Math.abs(device[0] - W * dpr) < 2 && Math.abs(device[1] - H * dpr) < 2 ? device : [W * dpr, H * dpr];
    const w = Math.max(1, Math.round(exact[0] * scale)), h = Math.max(1, Math.round(exact[1] * scale));
    if (el.width !== w || el.height !== h) renderer.setSize(w, h, false);
    dashMat.resolution.set(W, H);
  }
  function resize() {
    W = host.clientWidth; H = host.clientHeight; dpr = Math.min(devicePixelRatio || 1, 2);
    if (!W || !H) return;
    const inset = Math.min((state.inset ?? 0) + (state.insetRight ?? 0), W * 0.62), top = state.top ?? 0, w = W - inset, h = H - top;
    overlay.classList.toggle('tight', w < 720);
    fit(); camera.aspect = W / H;
    const tan = Math.tan((camera.fov * Math.PI) / 360);
    base.dist = Math.max(18.9 / (2 * tan * (w / H)), 13.8 / (2 * tan * (h / H))) + 2.6;
    measure = true; wake();
  }
  // Точный размер холста в экранных точках: при масштабе 125 % без него картинка замыливается.
  const watcher = new ResizeObserver(([entry]) => {
    const q = entry.devicePixelContentBoxSize?.[0];
    device = q ? [q.inlineSize, q.blockSize] : null;
    resize();
  });
  try { watcher.observe(host, { box: 'device-pixel-content-box' }); } catch { watcher.observe(host); }

  const ray = new THREE.Raycaster(), ptr = new THREE.Vector2();
  let down = null, hover = '', pointer = null, rect = null;
  const pick = (x, y) => {
    rect ??= el.getBoundingClientRect();
    ptr.set(((x - rect.left) / rect.width) * 2 - 1, -((y - rect.top) / rect.height) * 2 + 1);
    ray.setFromCamera(ptr, camera);
    return ray.intersectObjects([...lines.filter((l) => !l.cut).map((l) => l.mesh), ...targets], false)[0]?.object.userData.pick ?? null;
  };
  el.addEventListener('pointerdown', (e) => { rect = null; down = { x: e.clientX, y: e.clientY, yaw: drag.yaw, pitch: drag.pitch, moved: false }; el.setPointerCapture(e.pointerId); });
  el.addEventListener('pointermove', (e) => {
    if (down) {
      const dx = e.clientX - down.x, dy = e.clientY - down.y;
      if (!down.moved && Math.hypot(dx, dy) > 5) { down.moved = drag.on = true; el.style.cursor = 'grabbing'; }
      if (down.moved) { drag.yaw = clamp(down.yaw - dx * 0.004, -0.9, 0.9); drag.pitch = clamp(down.pitch + dy * 0.003, -0.42, 0.5); }
    } else pointer = [e.clientX, e.clientY]; // попадание считаем в кадре, не чаще одного раза
    touch();
  });
  el.addEventListener('pointerup', (e) => { if (down && !down.moved) { const p = pick(e.clientX, e.clientY); onPick(p?.[0] ?? null, p?.[1] ?? null); } down = null; drag.on = false; el.style.cursor = 'grab'; touch(); });
  el.addEventListener('pointercancel', () => { down = null; drag.on = false; });
  el.addEventListener('pointerleave', () => { pointer = [-1e4, -1e4]; wake(); });
  el.addEventListener('dblclick', () => { drag.yaw = drag.pitch = 0; touch(); });

  const v = V(0, 0, 0);
  /** Подпись встаёт ровно на экранную точку: иначе браузер размывает текст. */
  const place = (node, item, p, lift = 0) => {
    v.copy(p); v.y += lift; v.project(camera);
    const x = Math.round((((v.x + 1) / 2) * W - item.w / 2) * dpr) / dpr, y = Math.round((((1 - v.y) / 2) * H - item.h / 2) * dpr) / dpr;
    if (item.px !== x || item.py !== y) { item.px = x; item.py = y; node.style.transform = `translate(${x}px,${y}px)`; }
  };

  // Кадр рисуется только по делу: движение камеры, смена состояния, показ атаки. В покое цикл останавливается.
  let raf = 0, last = 0, settled = false, busyUntil = 0, slow = 16, streak = 0, flow = 0, flowAmp = 0, shadows = 3, gone = false;
  function wake() { if (!raf && !gone) raf = requestAnimationFrame(frame); }
  function touch() { busyUntil = performance.now() + 9000; wake(); }
  function frame(now) {
    raf = 0;
    if (!W || !H || !state.lines) { last = 0; return; } // сцена скрыта: видеокарту не занимаем
    const gap = last ? now - last : 16;
    last = now;
    if (gap < 250) { slow += (gap - slow) * 0.06; streak += 1; }
    const dt = Math.min(gap / 1000, 0.1), k = still || !settled ? 1 : 1 - Math.exp(-dt * 9); // первый кадр сразу на месте: цели не уезжают из-под мыши
    let moving = !settled;
    const go = (from, to, eps = 0.0004) => { if (Math.abs(to - from) < eps) return to; moving = true; return from + (to - from) * k; };
    cur.yaw = go(cur.yaw, base.yaw + drag.yaw); cur.pitch = go(cur.pitch, base.pitch + drag.pitch); cur.dist = go(cur.dist, base.dist, 0.004);
    const aim = play ? v.set(look.x + ghost.position.x * 0.06, look.y, look.z + ghost.position.z * 0.06) : v.copy(look);
    lookAt.set(go(lookAt.x, aim.x), look.y, go(lookAt.z, aim.z));
    shift = go(shift, (state.inset ?? 0) - (state.insetRight ?? 0), 0.3);
    if (!settled) overlay.style.visibility = '';
    settled = true;
    camera.position.set(lookAt.x + Math.sin(cur.yaw) * Math.cos(cur.pitch) * cur.dist, lookAt.y + Math.sin(cur.pitch) * cur.dist, lookAt.z + Math.cos(cur.yaw) * Math.cos(cur.pitch) * cur.dist);
    camera.lookAt(lookAt);
    camera.setViewOffset(W, H, -shift / 2, -(state.top ?? 0) / 2, W, H);
    camera.updateMatrixWorld(); // подписи считаются по этому же кадру

    if (pointer && !down) {
      const p = pick(...pointer), key = p ? p.join() : '';
      pointer = null;
      if (key !== hover) { hover = key; el.style.cursor = p ? 'pointer' : 'grab'; onHover(p?.[0] ?? null, p?.[1] ?? null); }
    }
    if (measure) { measure = false; for (const [node, item] of boxes()) { item.w = node.offsetWidth; item.h = node.offsetHeight; } }
    const alarm = state.alarm && !still ? 0.55 + 0.45 * Math.sin(now / 160) : 1;
    alarmFrame.visible = !!state.alarm; alarmFrame.material.opacity = alarm;
    for (const n of Object.values(N)) {
      n.hot = go(n.hot, n.hotTo, 0.01); n.halo.material.opacity = n.hot * (state.alarm ? alarm : 1); n.halo.visible = n.hot > 0.01;
      const lift = go(n.lift, hover === `node,${n.id}` || state.open === n.id ? 0.12 : 0, 0.002);
      if (lift !== n.lift) { n.lift = lift; n.g.position.y = n.y + lift; shadows = 2; }
      place(n.label, n, n.at, n.lift);
    }
    const live = !still && !software && !play && slow < 34;
    flowAmp = go(flowAmp, live && now < busyUntil && lines.some((l) => !l.cut) ? 1 : 0, 0.02);
    flow = (flow + dt * 1.5) % 3.4;
    for (const l of lines) {
      const u = l.m.uniforms;
      if (!l.cut) {
        l.fade = go(l.fade, l.fadeTo, 0.01); l.wide = go(l.wide, l.wideTo ?? 0.062, 0.001); u.opacity.value = l.fade; u.wide.value = l.wide;
        u.flow.value = flow; u.flowAmp.value = l.fadeTo < 1 ? 0 : flowAmp;
        const t = l.fresh && !still ? (now - l.t0 - 150) / (900 + l.edges.length * 350) : 1;
        u.reveal.value = t < 1 ? Math.max(0, t) * l.length : 1e4; if (t < 1) moving = true;
      }
      if (l.badge) place(l.badge, l, l.badgeAt);
    }
    for (const s of shields) { const t = s.old || still ? 1 : clamp((now - s.t0) / 420, 0, 1); s.o.visible = t > 0; s.o.position.y = s.y + (1 - ease(t)) * 1.2; s.o.userData.face.quaternion.copy(camera.quaternion); if (t < 1) moving = true; }
    if (decoy) { const t = still ? 1 : clamp((now - decoy.userData.t0) / 500, 0, 1); decoy.scale.setScalar(0.2 + 0.8 * ease(t)); decoy.userData.face.quaternion.copy(camera.quaternion); if (t < 1) moving = true; }
    if (play) {
      const e = play.line.edges[play.i], t = clamp((now - play.t0) / 1500, 0, 1), step = t * t * (3 - 2 * t);
      if (e) {
        ghost.position.copy(e.curve.getPoint(step)); play.line.m.uniforms.trail.value = e.curve.from + step * e.curve.length;
        const w = still ? 0.5 : (now / 1100) % 1; ghostRing.scale.setScalar(0.24 + w * 0.36); ghostRing.material.opacity = 0.8 * (1 - w);
        if (t >= 1 && !play.wait) { play.wait = now; play.got.push(e.b); mark([...play.got]); play.onStep(play.i + 1); }
        if (play?.wait && now - play.wait > 900) { play.i += 1; play.t0 = now; play.wait = 0; }
      } else if (now - play.t0 > 700) { const done = play.onStep; stop(); done(-1); }
    }
    const busy = moving || drag.on || !!play;
    // Слабая машина: в движении рисуем реже точек, в покое всегда родное разрешение.
    const want = busy && (software || (slow > 30 && streak > 40)) ? 0.7 : 1;
    if (want !== scale) { scale = want; fit(); }
    if (shadows > 0) { shadows -= 1; renderer.shadowMap.needsUpdate = true; }
    renderer.render(scene, camera);
    if (busy || flowAmp > 0 || shadows > 0 || (state.alarm && !still)) wake(); else { last = 0; if (slow < 30) streak = 0; }
  }
  drawTitles();
  document.fonts?.load('600 96px "Onest Variable"', 'Сеть').then(() => { if (!gone) { drawTitles(); measure = true; } }, () => {});
  document.fonts?.ready.then(() => { measure = true; wake(); });
  resize(); wake();
  return {
    set, run, stop, resize,
    dispose() { gone = true; cancelAnimationFrame(raf); watcher.disconnect(); lines.forEach((l) => l.badge?.remove()); free(scene); renderer.dispose(); pmrem.dispose(); host.replaceChildren(); },
  };
}
