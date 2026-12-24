// @ts-nocheck: описание для TypeScript лежит в stand3d.d.ts
// Объёмный макет стенда: узлы, пути атаки, щиты и приманка. Не знает, что опасно: только рисует переданное.
import * as THREE from 'three';
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';

const V = (x, y, z) => new THREE.Vector3(x, y, z);
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const ease = (t) => 1 - (1 - t) ** 3;
const bounce = (t) => { const c = 1.9; return 1 + (c + 1) * (t - 1) ** 3 + c * (t - 1) ** 2; };

export function createStand(host, { nodes, onPick, onHover = () => {}, onLost = () => {} }) {
  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;
  renderer.shadowMap.autoUpdate = false; // тени пересчитываем, только когда что-то сдвинулось
  const gl = renderer.getContext();
  const software = /swiftshader|llvmpipe|software|basic render/i.test(String(gl.getParameter(gl.getExtension('WEBGL_debug_renderer_info')?.UNMASKED_RENDERER_WEBGL ?? gl.RENDERER)));
  if (software) renderer.setPixelRatio(0.75);
  renderer.toneMapping = THREE.NeutralToneMapping;
  renderer.toneMappingExposure = 0.98;
  renderer.domElement.className = 'stage';
  host.append(renderer.domElement);
  renderer.domElement.addEventListener('webglcontextlost', (e) => { e.preventDefault(); onLost(); });
  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  host.append(overlay);

  const scene = new THREE.Scene();
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.42;
  const sun = new THREE.DirectionalLight('#fff8f0', 2.8);
  sun.position.set(-7, 15, 8);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  Object.assign(sun.shadow.camera, { left: -13, right: 13, top: 10, bottom: -10, near: 1, far: 40 });
  sun.shadow.bias = -0.0004;
  sun.shadow.normalBias = 0.03;
  sun.shadow.radius = 7;
  scene.add(sun, new THREE.HemisphereLight('#ffffff', '#a58cff', 0.45));
  const alarmLight = new THREE.PointLight('#ff2a1a', 0, 14);
  alarmLight.position.set(7, 4, 0);
  scene.add(alarmLight);

  const mat = (color, extra = {}) => new THREE.MeshPhysicalMaterial({ color, roughness: 0.42, clearcoat: 0.6, clearcoatRoughness: 0.25, ...extra });
  const box = (w, h, d, m, r = 0.08) => { const o = new THREE.Mesh(new RoundedBoxGeometry(w, h, d, 5, Math.min(r, h / 2, w / 2, d / 2)), m); o.castShadow = o.receiveShadow = true; return o; };
  const cyl = (r, h, m) => { const o = new THREE.Mesh(new THREE.CylinderGeometry(r, r, h, 56), m); o.castShadow = o.receiveShadow = true; return o; };
  const at = (o, x, y, z, parent) => { o.position.set(x, y, z); parent?.add(o); return o; };

  const floor = new THREE.Mesh(new THREE.PlaneGeometry(80, 80), new THREE.ShadowMaterial({ opacity: 0.26, color: '#3b1f52' }));
  floor.rotation.x = -Math.PI / 2;
  floor.position.y = -1.15;
  floor.receiveShadow = true;
  scene.add(floor);

  // Две сети: светлая площадка и тёмный зал ядра на ступень выше.
  const white = mat('#ffffff', { roughness: 0.6 });
  const ink = mat('#262338', { roughness: 0.35 });
  at(box(9.7, 0.95, 10.9, mat('#cbbcff', { roughness: 0.5 }), 0.4), -3.55, -0.52, 0, scene);
  at(box(8.1, 1.15, 11, ink, 0.4), 4.75, -0.42, 0, scene);

  const steel = mat('#d9d6e6', { metalness: 0.35, roughness: 0.3 });
  const dark = mat('#2b2840');
  const glow = (c, k = 1.4) => new THREE.MeshStandardMaterial({ color: c, emissive: c, emissiveIntensity: k });
  const blue = mat('#3d7bff'), mint = mat('#22c7a9'), sunY = mat('#ffc02e'), lilac = mat('#9a7bff'), coral = mat('#ff7f5c');
  const build = {
    ws(g) {
      const s = at(box(1.62, 1.04, 0.12, dark, 0.09), 0, 1.02, -0.28, g); s.rotation.x = -0.12;
      const p = at(box(1.44, 0.86, 0.03, glow('#4e8bff', 0.75), 0.04), 0, 0.01, 0.065, s);
      at(box(0.62, 0.09, 0.02, glow('#ffffff', 0.9), 0.03), -0.3, 0.22, 0.025, p);
      at(box(0.9, 0.07, 0.02, glow('#cfe0ff', 0.7), 0.03), -0.16, 0.04, 0.025, p);
      at(box(0.16, 0.42, 0.12, steel), 0, 0.36, -0.36, g); at(box(0.72, 0.07, 0.44, steel), 0, 0.17, -0.34, g);
      at(box(1.26, 0.1, 0.42, white), -0.1, 0.18, 0.5, g); at(box(0.2, 0.11, 0.3, white, 0.05), 0.82, 0.18, 0.5, g);
    },
    web(g) {
      const w = at(box(1.72, 1.22, 0.16, white, 0.12), 0, 0.92, 0, g); w.rotation.x = -0.16;
      at(box(1.72, 0.26, 0.18, blue, 0.1), 0, 0.5, 0.004, w);
      ['#ff6a5e', '#ffc02e', '#35d08a'].forEach((c, i) => at(new THREE.Mesh(new THREE.SphereGeometry(0.052, 20, 20), glow(c, 0.5)), -0.7 + i * 0.16, 0.5, 0.1, w));
      at(box(0.62, 0.6, 0.05, coral), -0.42, -0.1, 0.09, w); at(box(0.7, 0.12, 0.05, steel), 0.4, 0.12, 0.09, w);
      at(box(0.7, 0.12, 0.05, steel), 0.4, -0.1, 0.09, w); at(box(0.44, 0.14, 0.05, blue), 0.27, -0.33, 0.09, w);
      at(box(1.1, 0.14, 0.6, steel), 0, 0.2, -0.05, g);
    },
    dev(g) {
      at(box(1.7, 0.1, 1.1, steel, 0.05), 0, 0.19, 0.28, g); at(box(1.4, 0.03, 0.5, dark), 0, 0.25, 0.12, g);
      const l = at(box(1.7, 1.12, 0.08, dark, 0.06), 0, 0.76, -0.42, g); l.rotation.x = -0.2;
      [['#22c7a9', 0.5, -0.45], ['#ffc02e', 0.8, -0.18], ['#ff7ab8', 0.36, -0.4], ['#8fb4ff', 0.66, -0.12]].forEach(([c, w, x], i) => at(box(w, 0.09, 0.03, glow(c, 0.8), 0.03), x, 0.32 - i * 0.2, 0.05, l));
    },
    app(g) {
      for (let i = 0; i < 3; i += 1) {
        const b = at(box(1.42, 0.46, 1.2, i === 1 ? lilac : white, 0.1), 0, 0.4 + i * 0.52, 0, g);
        at(box(0.62, 0.1, 0.03, dark), -0.24, 0, 0.6, b);
        [0.3, 0.46].forEach((x, k) => at(new THREE.Mesh(new THREE.SphereGeometry(0.05, 16, 16), glow(k ? '#35d08a' : '#ffc02e', 1.2)), x, 0, 0.6, b));
      }
    },
    bak(g) {
      at(box(1.55, 1.42, 1.15, mint, 0.16), 0, 0.86, 0, g); at(box(1.28, 1.14, 0.06, mat('#17a98e')), 0, 0.86, 0.58, g);
      const wheel = at(cyl(0.34, 0.1, steel), 0, 0.9, 0.66, g); wheel.rotation.x = Math.PI / 2;
      for (let i = 0; i < 3; i += 1) { const s = at(box(0.86, 0.07, 0.07, white, 0.03), 0, 0.9, 0.74, g); s.rotation.z = (i * Math.PI) / 3; }
      at(cyl(0.1, 0.12, sunY), 0, 0.9, 0.76, g).rotation.x = Math.PI / 2;
    },
    db(g) {
      for (let i = 0; i < 3; i += 1) { at(cyl(0.95, 0.44, i === 1 ? white : sunY), 0, 0.46 + i * 0.54, 0, g); if (i) at(cyl(0.88, 0.1, ringMat), 0, 0.19 + i * 0.54, 0, g); }
    },
  };
  const plain = (g) => {
    for (let i = 0; i < 2; i += 1) at(box(1.42, 0.6, 1.2, i ? lilac : white, 0.1), 0, 0.46 + i * 0.68, 0, g);
  };
  const ringMat = glow('#ff3b2e', 1.6);
  const dome = new THREE.Mesh(new THREE.SphereGeometry(1.75, 48, 28, 0, Math.PI * 2, 0, Math.PI / 2), new THREE.MeshPhysicalMaterial({ color: '#ffffff', transparent: true, opacity: 0.16, roughness: 0.05, clearcoat: 1, depthWrite: false }));

  const N = {};
  for (const n of nodes) {
    const g = new THREE.Group();
    const raised = n.x > 1 ? 0.18 : 0;
    g.position.set(n.x, raised - 0.05, n.z);
    const goal = n.id === 'db', size = goal ? 3.2 : 2.6;
    const halo = at(box(size + 0.26, 0.1, size + 0.26, new THREE.MeshStandardMaterial({ color: '#ff3b2e', emissive: '#ff2418', emissiveIntensity: 0.9, transparent: true, opacity: 0 }), 0.3), 0, 0.04, 0, g);
    halo.castShadow = false;
    const tile = at(box(size, 0.2, size, n.x > 1 ? mat('#3a3654') : white, 0.3), 0, 0.06, 0, g);
    const model = new THREE.Group(); model.scale.setScalar(n.id === 'db' ? 1.12 : 1.24); model.position.y = n.id === 'db' ? -0.02 : -0.04; g.add(model); (build[n.id] ?? plain)(model);
    if (n.id === 'db') at(dome, 0, 0.16, 0, g).scale.setScalar(0.94);
    g.traverse((o) => { o.userData.pick = ['node', n.id]; });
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
    N[n.id] = { ...n, g, halo, tile, label, half: size / 2, y: raised, lift: 0, hot: 0, hotTo: 0 };
  }

  const world = new THREE.Group();
  scene.add(world);
  let lines = [], shields = [], decoy = null, state = {}, signature = '', mode = 'open', born = 0;

  const edgeCurve = (a, b, off) => {
    const A = N[a], B = N[b], from = V(A.x, 0, A.z), to = V(B.x, 0, B.z), dir = to.clone().sub(from).normalize(), side = V(-dir.z, 0, dir.x);
    const cut = (n) => n.half / Math.max(Math.abs(dir.x), Math.abs(dir.z)) + 0.05;
    const p0 = from.clone().addScaledVector(dir, cut(A)).addScaledVector(side, off * 0.8).setY(A.y + 0.3);
    const p1 = to.clone().addScaledVector(dir, -cut(B) - 0.34).addScaledVector(side, off * 0.8).setY(B.y + 0.3);
    const len = p0.distanceTo(p1), h = 0.32 + len * 0.13;
    const k = (t, y) => p0.clone().lerp(p1, t).addScaledVector(side, off * 0.5).setY(y);
    return new THREE.CubicBezierCurve3(p0, k(0.28, A.y + h + 0.3), k(0.72, B.y + h + 0.3), p1);
  };
  const free = (o) => o.traverse((c) => { c.geometry?.dispose(); if (c.material && c.userData.own) c.material.dispose(); });

  function rebuild(next) {
    lines.forEach((l) => l.badge?.remove());
    free(world); world.clear(); lines = []; shields = [];
    const on = {};
    const known = (l) => l.edges.filter(([a, b]) => N[a] && N[b] && a !== b);
    next.lines.forEach((l) => known(l).forEach(([a, b]) => (on[a + b] ??= []).push(l.id)));
    for (const l of next.lines) {
      const hops = known(l);
      if (!hops.length) continue;
      const m = l.cut
        ? new THREE.MeshStandardMaterial({ color: '#a9a3bd', transparent: true, opacity: 0.45, roughness: 0.8 })
        : mat(l.color, { roughness: 0.18, clearcoat: 1, clearcoatRoughness: 0.08, emissive: l.color, emissiveIntensity: 0.28, transparent: true });
      const item = { ...l, m, group: new THREE.Group(), edges: [], beads: [], fade: 1, fadeTo: 1, t0: born, top: l.tentative ? 0.5 : 1 };
      hops.forEach(([a, b]) => {
        const ids = on[a + b], curve = edgeCurve(a, b, (ids.indexOf(l.id) - (ids.length - 1) / 2) * Math.min(0.42, 1.7 / ids.length));
        const tube = new THREE.Mesh(new THREE.TubeGeometry(curve, 56, l.cut ? 0.05 : 0.115, 14), m);
        const tip = new THREE.Mesh(new THREE.ConeGeometry(0.27, 0.5, 28), m);
        tip.position.copy(curve.getPoint(1)); tip.quaternion.setFromUnitVectors(V(0, 1, 0), curve.getTangent(1)); tip.translateY(0.12);
        tip.visible = !l.cut;
        const hit = new THREE.Mesh(new THREE.TubeGeometry(curve, 20, 0.32, 6), new THREE.MeshBasicMaterial({ visible: false }));
        for (const o of [tube, tip]) { o.castShadow = !l.cut; o.userData.own = true; }
        hit.userData.pick = ['line', l.id];
        item.group.add(tube, tip); if (!l.cut) item.group.add(hit);
        item.edges.push({ curve, tube, tip, count: tube.geometry.index.count, a, b });
      });
      if (!l.cut && !l.tentative && !still) for (let i = 0; i < hops.length * 2; i += 1) { const s = new THREE.Mesh(new THREE.SphereGeometry(0.155, 18, 18), glow('#ffffff', 0.9)); item.group.add(s); item.beads.push(s); }
      if (!l.cut) {
        // Кружок ставим на самое свободное место линии: подальше от узлов, подписей и других кружков.
        const taken = [...Object.values(N).flatMap((n) => [V(n.x, 0, n.z), V(n.x, 0, n.z + n.half + 0.6)]), ...lines.filter((x) => x.badgeAt).map((x) => x.badgeAt)];
        const room = ([e, k]) => { const q = e.curve.getPoint(k); return Math.min(...taken.map((o) => Math.hypot(o.x - q.x, (o.z - q.z) * 0.9))) - item.edges.indexOf(e) * 0.12; };
        const places = item.edges.flatMap((e) => [0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8].map((k) => [e, k]));
        const [home, spot] = places.reduce((a, p) => (room(p) > room(a) ? p : a));
        const badge = document.createElement('button');
        badge.type = 'button'; badge.className = 'num'; badge.textContent = l.label; badge.style.setProperty('--c', l.color);
        badge.setAttribute('aria-label', `Путь ${l.label}`); badge.onclick = () => onPick('line', l.id);
        overlay.append(badge); item.badge = badge; item.badgeAt = home.curve.getPoint(spot);
      }
      world.add(item.group); lines.push(item);
    }
    // Ключ или пароль, взятый на одном узле и применённый с другого: золотая цепочка.
    for (const [a, b] of next.carries ?? []) {
      if (!N[a] || !N[b]) continue;
      const c = edgeCurve(a, b, 1.5), n = Math.max(6, Math.round(c.getLength() / 0.42));
      for (let i = 0; i <= n; i += 1) {
        const link = new THREE.Mesh(new THREE.TorusGeometry(0.13, 0.045, 10, 22), keyMat);
        link.position.copy(c.getPoint(i / n)); link.lookAt(link.position.clone().add(c.getTangent(i / n)));
        link.rotateY(Math.PI / 2); link.rotateX((i % 2) * (Math.PI / 2)); link.castShadow = true; world.add(link);
      }
    }
    const merged = new Map();
    for (const s of next.shields) { const k = `${s.id}${s.b}`, m = merged.get(k) ?? { ...s, at: [] }; if (!N[s.a] || !N[s.b]) continue; m.at.push(s.a === s.b ? V(N[s.b].x - N[s.b].half * 0.95, N[s.b].y + 0.5, N[s.b].z) : edgeCurve(s.a, s.b, 0).getPoint(0.84)); merged.set(k, m); }
    [...merged.values()].forEach((s, i) => {
      const o = new THREE.Group(), sh = new THREE.Shape();
      sh.moveTo(0, 0.72); sh.bezierCurveTo(0.24, 0.56, 0.46, 0.5, 0.62, 0.5); sh.bezierCurveTo(0.64, -0.1, 0.42, -0.5, 0, -0.76); sh.bezierCurveTo(-0.42, -0.5, -0.64, -0.1, -0.62, 0.5); sh.bezierCurveTo(-0.46, 0.5, -0.24, 0.56, 0, 0.72);
      const geo = (d) => new THREE.ExtrudeGeometry(sh, { depth: d, bevelEnabled: true, bevelSize: 0.06, bevelThickness: 0.06, bevelSegments: 5, curveSegments: 20 });
      const back = new THREE.Mesh(geo(0.14), mat('#ffffff')); back.scale.setScalar(1.14); back.position.z = -0.06;
      const face = new THREE.Mesh(geo(0.16), mat('#0fae6b', { roughness: 0.2, clearcoat: 1 }));
      const v1 = box(0.14, 0.34, 0.1, mat('#ffffff'), 0.05), v2 = box(0.14, 0.62, 0.1, mat('#ffffff'), 0.05);
      at(v1, -0.19, -0.05, 0.26, o).rotation.z = 0.75; at(v2, 0.1, 0.05, 0.26, o).rotation.z = -0.62;
      o.add(back, face); o.traverse((c) => { c.castShadow = true; c.userData.own = true; c.userData.pick = ['shield', s.id]; });
      const p = s.at.reduce((a, q) => a.add(q), V(0, 0, 0)).divideScalar(s.at.length);
      o.position.copy(p).setY(p.y + 0.62); o.scale.setScalar(1.2);
      world.add(o); shields.push({ o, y: p.y + 0.62, t0: performance.now() + i * 160, old: s.old });
    });
  }

  const keyMat = mat('#ffc02e', { metalness: 0.55, roughness: 0.18, emissive: '#ff9d00', emissiveIntensity: 0.25 });
  function setDecoy(id) {
    if (decoy) { scene.remove(decoy); decoy = null; }
    if (!id || !N[id]) return;
    decoy = new THREE.Group();
    const ring = new THREE.Mesh(new THREE.TorusGeometry(0.3, 0.1, 18, 40), keyMat);
    at(ring, 0, 0.42, 0, decoy); at(box(0.17, 0.95, 0.15, keyMat), 0, -0.28, 0, decoy); at(box(0.34, 0.14, 0.14, keyMat, 0.03), 0.2, -0.64, 0, decoy); at(box(0.26, 0.14, 0.14, keyMat, 0.03), 0.16, -0.4, 0, decoy);
    decoy.traverse((c) => { c.castShadow = true; c.userData.pick = ['decoy', id]; });
    decoy.position.set(N[id].x, 3, N[id].z); decoy.userData.t0 = performance.now(); scene.add(decoy);
  }

  function set(next) {
    const shieldIds = (state.shields ?? []).map((s) => s.id + s.a);
    const sig = JSON.stringify([next.lines, next.carries, next.shields.map((s) => s.id + s.a)]);
    if (sig !== signature) {
      signature = sig; born = moved = performance.now();
      rebuild({ ...next, shields: next.shields.map((s) => ({ ...s, old: shieldIds.includes(s.id + s.a) })) });
    }
    if (next.decoy !== state.decoy) { moved = performance.now(); setDecoy(next.decoy); }
    state = next; mode = next.mode;
    moved = performance.now();
    ringMat.color.set(mode === 'open' ? '#ff3b2e' : mode === 'closed' ? '#1fd48a' : mode === 'warn' ? '#ffb020' : '#8a7bff'); ringMat.emissive.copy(ringMat.color);
    dome.material.color.copy(ringMat.color);
    lines.forEach((l) => { l.fadeTo = !next.focus || l.cut || l.id === next.focus ? l.top : 0.13; l.badge?.classList.toggle('dim', l.fadeTo < l.top); });
    for (const n of Object.values(N)) { const off = (next.silent ?? []).includes(n.id); n.label.classList.toggle('silent', off); n.label.children[1].textContent = off ? 'не отвечает' : n.sub; }
    if (!play) mark(next.hot ?? []);
    if (next.inset !== undefined) resize();
  }
  function mark(ids) { for (const n of Object.values(N)) { n.hotTo = ids.includes(n.id) ? 1 : 0; n.label.classList.toggle('hot', !!n.hotTo); } }

  // Проигрывание атаки по шагам.
  let play = null;
  const ghost = new THREE.Mesh(new THREE.SphereGeometry(0.34, 32, 32), glow('#ff2a1a', 1.3));
  ghost.castShadow = true; ghost.visible = false; scene.add(ghost);
  const ghostLight = new THREE.PointLight('#ff3a2a', 14, 5); ghost.add(ghostLight);
  function run(id, onStep) {
    const line = lines.find((l) => l.id === id);
    if (!line) return false;
    play = { line, i: 0, t0: performance.now(), onStep, got: [line.edges[0].a] };
    mark(play.got); ghost.visible = true; onStep(0); return true;
  }
  function stop() { if (!play) return; play = null; ghost.visible = false; mark(state.hot ?? []); }

  const camera = new THREE.PerspectiveCamera(26, 1, 1, 120);
  const look = V(0.35, 0.2, 0.1), lookAt = look.clone(), base = { yaw: -0.13, pitch: 0.92, dist: 30 }, cur = { yaw: -0.5, pitch: 0.5, dist: 44 }, drag = { yaw: 0, pitch: 0, on: false };
  let W = 1, H = 1, shift = 430;
  function resize() {
    W = host.clientWidth || 1; H = host.clientHeight || 1;
    const inset = Math.min((state.inset ?? 0) + (state.insetRight ?? 0), W * 0.62), top = state.top ?? 0, w = W - inset, h = H - top;
    overlay.classList.toggle('tight', w < 720);
    renderer.setSize(W, H, false); camera.aspect = W / H;
    const tan = Math.tan((camera.fov * Math.PI) / 360);
    base.dist = Math.max(18.9 / (2 * tan * (w / H)), 13.8 / (2 * tan * (h / H))) + 2.6;
  }
  const watcher = new ResizeObserver(resize);
  watcher.observe(host);

  const ray = new THREE.Raycaster(), ptr = new THREE.Vector2();
  let down = null, hover = '';
  const pick = (e) => {
    const r = renderer.domElement.getBoundingClientRect();
    ptr.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
    ray.setFromCamera(ptr, camera);
    const hits = ray.intersectObjects([world, ...Object.values(N).map((n) => n.g), ...(decoy ? [decoy] : [])], true).filter((h) => h.object.userData.pick && h.object !== dome);
    return hits[0]?.object.userData.pick ?? null;
  };
  const el = renderer.domElement;
  el.addEventListener('pointerdown', (e) => { down = { x: e.clientX, y: e.clientY, yaw: drag.yaw, pitch: drag.pitch, moved: false }; el.setPointerCapture(e.pointerId); });
  el.addEventListener('pointermove', (e) => {
    if (down) {
      const dx = e.clientX - down.x, dy = e.clientY - down.y;
      if (Math.hypot(dx, dy) > 5) down.moved = true;
      if (down.moved) { drag.on = true; drag.yaw = THREE.MathUtils.clamp(down.yaw - dx * 0.004, -0.9, 0.9); drag.pitch = THREE.MathUtils.clamp(down.pitch + dy * 0.003, -0.42, 0.5); el.style.cursor = 'grabbing'; }
      return;
    }
    const p = pick(e), k = p ? p.join() : '';
    el.style.cursor = p ? 'pointer' : 'grab';
    if (k !== hover) { hover = k; onHover(p?.[0] ?? null, p?.[1] ?? null); }
  });
  el.addEventListener('pointerup', (e) => { if (down && !down.moved) { const p = pick(e); onPick(p?.[0] ?? null, p?.[1] ?? null); } down = null; drag.on = false; el.style.cursor = 'grab'; });
  el.addEventListener('dblclick', () => { drag.yaw = drag.pitch = 0; });

  const v = V(0, 0, 0);
  const place = (node, p) => { v.copy(p).project(camera); node.style.transform = `translate(${((v.x + 1) / 2) * W}px,${((1 - v.y) / 2) * H}px) translate(-50%,-50%)`; };
  let raf = 0, last = performance.now(), slow = 16, eased = last, quality = software ? 0 : 2, drawn = 0, moved = last;
  const gap = () => (software ? 110 : play || drag.on ? 0 : 22); // без видеокарты бережём процессор
  let settled = false, lastHover = '', lastOpen = null;
  function frame(now) {
    raf = requestAnimationFrame(frame);
    if (!host.clientWidth || !state.lines) { last = now; return; } // сцена скрыта: видеокарту не занимаем
    if (now - drawn < gap()) return;
    drawn = now;
    slow = slow * 0.95 + Math.min(now - last, 400) * 0.05;
    if (quality > 0 && slow > 45 && now - eased > 2500) { // слабая машина: сначала чёткость, затем тени
      eased = now; quality -= 1; slow = 16;
      if (quality === 1) { renderer.setPixelRatio(1); resize(); }
      if (quality === 0) { renderer.setPixelRatio(0.75); resize(); }
    }
    const dt = Math.min((now - last) / 1000, 0.5); last = now;
    const k = still || !settled ? 1 : 1 - Math.exp(-dt * 5); // первый кадр сразу на месте: цели не уезжают из-под мыши
    settled = true;
    cur.yaw += (base.yaw + drag.yaw - cur.yaw) * k;
    cur.pitch += (base.pitch + drag.pitch - cur.pitch) * k;
    cur.dist += (base.dist - cur.dist) * k;
    const aim = play ? V(look.x + ghost.position.x * 0.06, look.y, look.z + ghost.position.z * 0.06) : look;
    lookAt.lerp(aim, k);
    camera.position.set(lookAt.x + Math.sin(cur.yaw) * Math.cos(cur.pitch) * cur.dist, lookAt.y + Math.sin(cur.pitch) * cur.dist, lookAt.z + Math.cos(cur.yaw) * Math.cos(cur.pitch) * cur.dist);
    camera.lookAt(lookAt);
    shift += (((state.inset ?? 0) - (state.insetRight ?? 0)) - shift) * k;
    camera.setViewOffset(W, H, -shift / 2, -(state.top ?? 0) / 2, W, H);
    camera.updateMatrixWorld(); // подписи считаются по этому же кадру

    for (const n of Object.values(N)) {
      n.hot += (n.hotTo - n.hot) * k; n.halo.material.opacity = n.hot; n.halo.visible = n.hot > 0.01;
      const lift = hover === `node,${n.id}` || state.open === n.id ? 0.24 : 0; n.lift += (lift - n.lift) * k; n.g.position.y = n.y - 0.05 + n.lift;
      place(n.label, V(n.x, n.y + n.lift, n.z + n.half + (n.id === 'db' ? 0.62 : 0.6)));
    }
    for (const l of lines) {
      l.fade += (l.fadeTo - l.fade) * k; if (!l.cut) { l.m.opacity = l.fade; l.m.depthWrite = l.fade > 0.6; }
      const grow = l.fresh && !still ? Math.min(1, (now - l.t0 - 150) / 1300) * l.edges.length : l.edges.length;
      l.edges.forEach((e, i) => { const g = THREE.MathUtils.clamp(grow - i, 0, 1); e.tube.geometry.setDrawRange(0, Math.floor((e.count * g) / 6) * 6); e.tip.visible = !l.cut && g >= 1; e.tube.castShadow = !l.cut && l.fade > 0.5; });
      l.beads.forEach((b, i) => { const q = ((now / 2600 + i / l.beads.length) % 1) * l.edges.length, e = l.edges[Math.floor(q)]; b.visible = l.fade > 0.6 && grow >= l.edges.length && !play; b.position.copy(e.curve.getPoint(q % 1)); });
      if (l.badge) place(l.badge, l.badgeAt);
    }
    for (const s of shields) { const t = s.old || still ? 1 : THREE.MathUtils.clamp((now - s.t0) / 620, 0, 1); s.o.visible = t > 0; s.o.position.y = s.y + (1 - bounce(t)) * 3; s.o.quaternion.copy(camera.quaternion); }
    if (decoy) { const t = still ? 1 : ease(THREE.MathUtils.clamp((now - decoy.userData.t0) / 700, 0, 1)); decoy.position.y = 3.05 + (1 - t) * 3 + (still ? 0 : Math.sin(now / 500) * 0.09); decoy.rotation.y = still ? 0.4 : now / 900; }
    alarmLight.intensity = state.alarm ? 60 + Math.sin(now / 130) * 55 : 0;
    ringMat.emissiveIntensity = 1.3 + (still ? 0 : Math.sin(now / 420) * 0.5);
    if (play) {
      const e = play.line.edges[play.i], t = (now - play.t0) / 1500;
      if (e) {
        ghost.position.copy(e.curve.getPoint(ease(THREE.MathUtils.clamp(t, 0, 1)))).y += 0.12;
        if (t >= 1 && !play.wait) { play.wait = now; play.got.push(e.b); mark([...play.got]); play.onStep(play.i + 1); }
        if (play.wait && now - play.wait > 900) { play.i += 1; play.t0 = now; play.wait = 0; }
      } else if (now - play.t0 > 700) { const done = play.onStep; stop(); done(-1); }
    }
    if (hover !== lastHover || state.open !== lastOpen) { lastHover = hover; lastOpen = state.open; moved = now; }
    if (now - moved < 2600 || play || (decoy && quality > 0)) renderer.shadowMap.needsUpdate = true;
    renderer.render(scene, camera);
  }
  resize(); raf = requestAnimationFrame(frame);
  return { set, run, stop, resize, dispose() { cancelAnimationFrame(raf); watcher.disconnect(); renderer.dispose(); pmrem.dispose(); host.replaceChildren(); } };
}
