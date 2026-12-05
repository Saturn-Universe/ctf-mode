export const styles = String.raw`
:root { color-scheme: dark; font: 13px ui-monospace, Consolas, monospace; background: #07080c; color: #ebe5da; }
* { box-sizing: border-box; }
body { margin: 0; }
header { height: 54px; border-bottom: 1px solid rgba(255,255,255,0.085); display: flex; align-items: center;
  justify-content: space-between; gap: 12px; padding: 0 clamp(10px, 2.5vw, 36px); }
.brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
#session-select { max-width: 170px; background: rgba(255,255,255,0.04); color: #dfc79d;
  border: 1px solid rgba(216,195,158,0.28); border-radius: 5px; padding: 3px 7px;
  font: 11px ui-monospace, Consolas, monospace; cursor: pointer; }
#session-select option { background: #0c0e15; color: #ebe5da; }
h1 { min-width: 0; font-size: 14px; font-weight: 600; margin: 0; color: #f2efe9; letter-spacing: .1em;
  text-transform: uppercase; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
#metrics { display: flex; flex: 0 1 auto; gap: clamp(6px, 2vw, 28px); font-variant-numeric: tabular-nums; white-space: nowrap; }
.metric { display: flex; align-items: baseline; gap: .55em; }
.metric-label { font-size: .82em; color: #5c5850; }
.metric:first-child .metric-value { color: #dfc79d; }
.metric:nth-child(2) .metric-value { color: #6ee7b7; }
#orbit { position: fixed; inset: 54px 0 0; }
canvas { display: block; width: 100%; height: 100%; touch-action: none; cursor: grab; }
canvas:active { cursor: grabbing; }
#controls { position: absolute; bottom: 12px; left: 14px; display: flex; gap: 6px; }
#controls button { padding: 5px 7px; border: 0; background: transparent; color: #5c5850;
  font: 10px ui-monospace, Consolas, monospace; letter-spacing: .12em; cursor: pointer; }
#controls button:hover, #controls button:focus-visible { color: #f2efe9; }
#panel { position: absolute; top: 0; left: 0; width: min(312px, calc(100vw - 28px));
  max-height: calc(100% - 28px); overflow: auto; padding: 12px 13px;
  background: rgba(12, 14, 21, 0.92); backdrop-filter: blur(18px);
  border: 1px solid rgba(216, 195, 158, 0.3); border-radius: 10px;
  box-shadow: 0 18px 48px rgba(0,0,0,0.62); overflow-wrap: anywhere;
  font-size: 11px; line-height: 1.45; }
#panel .eyebrow { display: flex; align-items: center; gap: 7px; min-height: 16px; margin: 0 22px 7px 0;
  color: #b3a896; font-size: 9px; letter-spacing: .09em; text-transform: uppercase; }
#panel .status-dot { flex: 0 0 5px; height: 5px; border-radius: 50%; background: #dfc79d; }
#panel .title-row { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; margin-bottom: 8px; }
#panel h2 { color: #faf6ee; font-size: 14px; margin: 0; }
#panel .points { color: #dfc79d; white-space: nowrap; }
#panel .details { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 5px 12px;
  margin: 0; padding: 7px 0; border-block: 1px solid #ffffff12; }
#panel dt, #panel h3 { color: #a49a8b; font-size: 10px; font-weight: 500; }
#panel dd { margin: 0; }
#panel h3 { margin: 8px 0 3px; }
#panel p { color: #d3cbc0; white-space: pre-wrap; margin: 0; }
#panel ul { list-style: none; padding: 0; margin: 0; }
#panel .ledger-entry { margin: 3px 0; border-left: 1px solid #68645e; padding-left: 7px; white-space: pre-wrap; }
#panel .hypothesis { border-left-color: #dfc79d; color: #dfc79d; }
#panel .artifacts { color: #b3a896; font: 10px/1.55 ui-monospace, Consolas, monospace; }
#panel .artifacts li { white-space: pre-wrap; }
#panel button { font: inherit; color: inherit; background: transparent; border: 0; cursor: pointer; }
#panel .close { position: absolute; right: 6px; top: 4px; font-size: 19px; line-height: 1; padding: 4px 6px; color: #b3a896; }
#panel .close:hover, #panel .close:focus-visible { color: #faf6ee; }
#panel .jump { display: flex; width: 100%; text-align: left; justify-content: space-between;
  gap: 8px; padding: 6px 1px; border-top: 1px solid #ffffff12; }
#panel .jump:hover, #panel .jump:focus-visible { color: #fff; background: #ffffff12; }
@media (max-width: 630px) {
  #metrics { font-size: clamp(8px, 2.8vw, 11px); gap: clamp(3px, 2vw, 13px); }
  #panel { max-height: min(56%, calc(100% - 28px)); }
}
@media (max-width: 450px) {
  header { display: grid; grid-template-columns: minmax(0, 1fr); align-content: center; gap: 4px; }
  #metrics { justify-self: end; }
}
@media (max-width: 320px) {
  .metric { gap: .25em; }
  #metrics { gap: 5px; }
}
`;

export const clientScript = String.raw`
const canvas = document.querySelector('canvas');
const ctx = canvas.getContext('2d');
const title = document.querySelector('h1');
const sessionSelect = document.getElementById('session-select');
const metrics = [...document.querySelectorAll('.metric-value')];
const panel = document.getElementById('panel');
const pauseButton = document.getElementById('pause');
const colors = { solved: '#6ee7b7', running: '#7dd3fc', blocked: '#fbbf24', queued: '#94a3b8' };
const planetGlyphs = [' ', '·', ':', ';', '+', '*', '#'];
const planetColors = ['#2b2824', '#524b41', '#857763', '#bca98d', '#e5d8c1', '#faf6ee'];
const moonGlyphs = ['·', ':', '+', '*'];
const bg = '#07080c';
const tau = Math.PI * 2;
const cameraDistance = 12;
const defaultYaw = .25, defaultPitch = .36, tiltZ = -.32;
const cosT = Math.cos(tiltZ), sinT = Math.sin(tiltZ);
const labelFont = '11px monospace';
const labelOffset = 23;
const tokenFormat = new Intl.NumberFormat('zh-CN', { notation: 'compact' });
const clamp = (value, low, high) => Math.max(low, Math.min(high, value));
const smoothstep = (low, high, value) => {
  const t = clamp((value - low) / (high - low), 0, 1);
  return t * t * (3 - 2 * t);
};
const stars = Array.from({ length: 90 }, (_, i) => [
  (i * .618034 + .47) % 1, (i * .754878 + .19) % 1, .11 + .24 * ((i * .414214) % 1),
]);
const ringRadii = [1.38, 1.48, 1.58, 1.68, 1.92, 2.04, 2.16];
const ringSamples = 220;
const ringLight = { x: -.54, y: -.42, z: .73 };
const ringLightLength = Math.hypot(ringLight.x, ringLight.y, ringLight.z);
const ringLayers = ringRadii.map((r, layer) => Array.from({ length: ringSamples }, (_, i) => {
  const a = (i + layer * .19) * tau / ringSamples;
  const x0 = r * Math.cos(a);
  const pt = { x: x0 * cosT, y: x0 * sinT, z: r * Math.sin(a) };
  const projSun = pt.x * ringLight.x + pt.y * ringLight.y + pt.z * ringLight.z;
  const perpDist = Math.sqrt(Math.max(0, r * r - (projSun / ringLightLength) ** 2));
  const shadowFactor = projSun < 0 ? .18 + .82 * smoothstep(.72, 1.32, perpDist) : 1;
  const sunBias = .86 + .14 * (projSun / r);
  return { pt, brightness: shadowFactor * sunBias * (layer < 4 ? .89 : .72),
    glyph: i % 17 === 0 ? ':' : '·' };
}));

let board = { metadata: {}, challenges: [], revision: -1 };
let boardSessionId;
const initialParams = new URLSearchParams(location.search);
let requestedSessionId = initialParams.get('session') || initialParams.get('sessionId') || '';
let stream;
const phases = new Map();
let selected;
let ledger;
let detailRequest;
let elapsedField;
let width = 1, height = 1, camPitch = defaultPitch, camYaw = defaultYaw;
let targetPitch = camPitch, targetYaw = camYaw, cosY, sinY, cosP, sinP;
let spin = 0, helperTime = 0, paused = false, lastTime = 0, lastTelemetry = 0;
let pointer, hover;
let hit = [], center = { x: 0, y: 0, r: 0 };

function updateTelemetry(now = Date.now()) {
  const items = board.challenges;
  const solved = items.filter((item) => item.status === 'solved');
  const running = items.filter((item) => item.status === 'running').length;
  const seconds = Math.max(0, Math.ceil((Date.parse(board.metadata.endTime) - now) / 1000));
  const two = (v) => String(v).padStart(2, '0');
  const countdown = Number.isFinite(seconds)
    ? [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60].map(two).join(':') : '—';
  const values = [
    countdown, two(solved.length) + '/' + two(items.length), running,
    solved.reduce((n, item) => n + (item.points || 0), 0),
    tokenFormat.format(items.reduce((n, item) => n + (item.tokens || 0), 0)),
  ];
  values.forEach((value, index) => { metrics[index].textContent = value; });
  if (elapsedField) elapsedField.textContent = formatElapsed(challengeElapsed(
    items.find((item) => item.id === selected), now));
}

function resize() {
  const rect = canvas.getBoundingClientRect();
  width = Math.max(1, rect.width);
  height = Math.max(1, rect.height);
  const scale = Math.min(2, devicePixelRatio || 1);
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  ctx.setTransform(scale, 0, 0, scale, 0, 0);
}
new ResizeObserver(resize).observe(canvas);
resize();

function rotate({ x, y, z }) {
  const x1 = x * cosY + z * sinY;
  const z1 = -x * sinY + z * cosY;
  return { x: x1, y: y * cosP + z1 * sinP, z: -y * sinP + z1 * cosP };
}

function project(p, radius = center.r) {
  const scale = cameraDistance / Math.max(3.5, cameraDistance - p.z);
  return { x: center.x + p.x * radius * scale, y: center.y + p.y * radius * scale, z: p.z };
}

function projectRings() {
  const rear = [], front = [];
  const stride = center.r < 70 ? 2 : 1;
  for (const layer of ringLayers) {
    for (let index = 0; index < layer.length; index += stride) {
      const { pt, brightness, glyph } = layer[index];
      const p = project(rotate(pt));
      const depthEase = .42 + .58 * (.5 + .5 * Math.tanh(p.z * .85));
      (p.z < 0 ? rear : front).push({ x: p.x, y: p.y, i: depthEase * brightness, glyph });
    }
  }
  return { rear, front };
}

function paintRings(points) {
  ctx.font = '10px monospace';
  for (const { x, y, i, glyph } of points) {
    ctx.fillStyle = 'rgba(' + Math.round(92 + 153 * i) + ',' + Math.round(82 + 151 * i) + ','
      + Math.round(68 + 142 * i) + ',' + (.24 + .72 * i) + ')';
    ctx.fillText(glyph, x, y);
  }
}

function disc(x, y, r) {
  ctx.beginPath();
  ctx.arc(x, y, r, 0, tau);
  ctx.fill();
}

function paintPlanet() {
  const { x, y, r } = center;
  ctx.fillStyle = bg;
  disc(x, y, .99 * r);
  const cell = clamp(r / 12, 7.2, 10);
  ctx.font = (cell * 1.15) + 'px monospace';
  const axis = rotate({ x: -sinT, y: cosT, z: 0 });
  const meridian = rotate({ x: cosT, y: sinT, z: 0 });
  const equator = rotate({ x: 0, y: 0, z: 1 });
  const cosSpin = Math.cos(spin), sinSpin = Math.sin(spin);
  const bound = Math.floor(r / cell) * cell;
  for (let dy = -bound; dy <= bound; dy += cell) {
    for (let dx = -bound; dx <= bound; dx += cell) {
      const nx = dx / r, ny = dy / r, rr = nx * nx + ny * ny;
      if (rr > 1) continue;
      const nz = Math.sqrt(1 - rr);
      const light = Math.max(0, -.52 * nx - .44 * ny + .73 * nz);
      const latitude = axis.x * nx + axis.y * ny + axis.z * nz;
      const longitude = (meridian.x * nx + meridian.y * ny + meridian.z * nz) * cosSpin
        + (equator.x * nx + equator.y * ny + equator.z * nz) * sinSpin;
      const belts = .071 * Math.sin(latitude * 29 + .38 * Math.sin(longitude * 8))
        + .032 * Math.cos(latitude * 61 + longitude);
      const tone = clamp((.15 + .85 * light + belts) * Math.pow(nz, .35), 0, 1);
      ctx.fillStyle = planetColors[Math.round(tone * (planetColors.length - 1))];
      ctx.fillText(planetGlyphs[Math.round(tone * (planetGlyphs.length - 1))], x + dx, y + dy);
    }
  }
}

function tinySphere(x, y, radius, color) {
  const halo = ctx.createRadialGradient(x, y, radius * .55, x, y, radius * 1.55);
  halo.addColorStop(0, color + '44');
  halo.addColorStop(1, color + '00');
  ctx.fillStyle = halo;
  disc(x, y, radius * 1.55);
  ctx.fillStyle = bg;
  disc(x, y, radius);
  ctx.font = '7px monospace';
  for (let row = -2; row <= 2; row++) {
    for (let col = -2; col <= 2; col++) {
      const nx = col / 2.2, ny = row / 2.2, rr = nx * nx + ny * ny;
      if (rr > 1) continue;
      const nz = Math.sqrt(1 - rr);
      const tone = clamp((.19 - .52 * nx - .44 * ny + .73 * nz) * Math.pow(nz, .35), 0, 1);
      ctx.fillStyle = tone >= .81 ? '#faf6ee' : tone >= .45 ? color : color + '65';
      ctx.fillText(moonGlyphs[Math.round(tone * (moonGlyphs.length - 1))],
        x + nx * radius * .92, y + ny * radius * .92);
    }
  }
}

function orbit(theta, inclination, radius) {
  const swing = Math.sin(theta);
  return project(rotate({
    x: radius * Math.cos(theta),
    y: radius * swing * Math.sin(inclination),
    z: radius * swing * Math.cos(inclination),
  }));
}

function fitLabel(label, maxWidth) {
  if (ctx.measureText(label).width <= maxWidth) return label;
  if (ctx.measureText('…').width > maxWidth) return '';
  const chars = [...label];
  let low = 0, high = Math.min(chars.length, Math.ceil(maxWidth));
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (ctx.measureText(chars.slice(0, mid).join('') + '…').width <= maxWidth) low = mid;
    else high = mid - 1;
  }
  return chars.slice(0, low).join('') + '…';
}

function paintSatellite(satellite, hovered) {
  const { item, p, theta, radius, inclination, label } = satellite;
  const color = colors[item.status] || colors.queued;
  const locked = selected === item.id;
  const dustCount = locked ? 44 : 26;
  ctx.fillStyle = color;
  for (let k = dustCount - 1; k >= 0; k--) {
    const dust = orbit(theta - (k + 1) * .012, inclination, radius);
    const fade = 1 - k / dustCount;
    ctx.globalAlpha = Math.pow(fade, 1.8) * .32;
    disc(dust.x, dust.y, .95 + .35 * fade);
  }
  ctx.globalAlpha = 1;
  const helpers = (item.helpers || []).map((_, index, list) => {
    const a = helperTime + index * tau / list.length;
    return rotate({ x: Math.cos(a) * cosT, y: Math.cos(a) * sinT, z: Math.sin(a) });
  });
  function paintHelpers(front) {
    ctx.font = '9px monospace';
    ctx.fillStyle = color;
    for (const helper of helpers) {
      if ((helper.z >= 0) !== front) continue;
      ctx.globalAlpha = .55 + .28 * helper.z;
      const scale = 17 / (1 - .12 * helper.z);
      ctx.fillText('·', p.x + helper.x * scale, p.y + helper.y * scale);
    }
    ctx.globalAlpha = 1;
  }
  paintHelpers(false);
  tinySphere(p.x, p.y, 9.5 + clamp(p.z * .35, -1, 1), color);
  paintHelpers(true);
  ctx.font = labelFont;
  ctx.strokeStyle = 'rgba(7, 8, 12, 0.88)';
  ctx.lineWidth = 3;
  ctx.lineJoin = 'round';
  ctx.strokeText(label, p.x, p.y - labelOffset);
  ctx.fillStyle = locked || hovered ? '#faf6ee' : 'rgba(235, 229, 218, 0.78)';
  ctx.fillText(label, p.x, p.y - labelOffset);
  if (locked) {
    ctx.strokeStyle = '#dfc79d';
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (const sx of [-1, 1]) for (const sy of [-1, 1]) {
      const x = p.x + sx * 14, y = p.y + sy * 14;
      ctx.moveTo(x - sx * 5, y);
      ctx.lineTo(x, y);
      ctx.lineTo(x, y - sy * 5);
    }
    ctx.stroke();
  }
}

function positionPanel(anchor, anchorRadius, labelHalfWidth = 0) {
  if (!anchor || panel.hidden) return;
  const boxWidth = panel.offsetWidth, boxHeight = panel.offsetHeight;
  const margin = 14;
  const maxX = Math.max(margin, width - boxWidth - margin);
  const maxY = Math.max(margin, height - boxHeight - margin);
  const gap = anchorRadius + 19;
  const sideGap = Math.max(gap, labelHalfWidth + 8);
  const right = anchor.x + sideGap, left = anchor.x - sideGap - boxWidth;
  let x, y;
  if (right <= maxX || left >= margin) {
    x = right <= maxX ? right : left;
    y = clamp(anchor.y - boxHeight * .36, margin, maxY);
  } else {
    x = clamp(anchor.x - boxWidth / 2, margin, maxX);
    const below = anchor.y + gap, above = anchor.y - gap - boxHeight;
    y = below <= maxY ? below : above >= margin ? above : anchor.y < height / 2 ? maxY : margin;
  }
  x = Math.round(x);
  y = Math.round(y);
  const transform = 'translate(' + x + 'px, ' + y + 'px)';
  if (panel.style.transform !== transform) panel.style.transform = transform;
  const nearestX = clamp(anchor.x, x, x + boxWidth);
  const nearestY = clamp(anchor.y, y, y + boxHeight);
  const dx = nearestX - anchor.x, dy = nearestY - anchor.y;
  const distance = Math.hypot(dx, dy);
  const start = Math.min(anchorRadius, distance / 2);
  if (!distance) return;
  ctx.strokeStyle = 'rgba(223, 199, 157, 0.35)';
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(anchor.x + dx * start / distance, anchor.y + dy * start / distance);
  ctx.lineTo(nearestX, nearestY);
  ctx.stroke();
}

function satelliteAt(x, y) {
  const behindPlanet = Math.hypot(x - center.x, y - center.y) <= .99 * center.r;
  for (let i = hit.length - 1; i >= 0; i--) {
    const { p, labelHalfWidth } = hit[i];
    if (p.z < 0 && behindPlanet) continue;
    if (Math.hypot(x - p.x, y - p.y) <= 16
      || (labelHalfWidth > 0 && Math.abs(x - p.x) <= labelHalfWidth + 3
        && Math.abs(y - p.y + labelOffset) <= 7)) return hit[i];
  }
}

function frame(timestamp) {
  const tick = lastTime ? clamp((timestamp - lastTime) / (1000 / 60), 0, 3) : 1;
  lastTime = timestamp;
  if (!paused) {
    spin = (spin + .0024 * tick) % tau;
    helperTime = (helperTime + .008 * tick) % tau;
  }
  camPitch += (targetPitch - camPitch) * .14;
  camYaw += (targetYaw - camYaw) * .14;
  cosY = Math.cos(camYaw);
  sinY = Math.sin(camYaw);
  cosP = Math.cos(camPitch);
  sinP = Math.sin(camPitch);
  if (timestamp - lastTelemetry >= 1000) {
    updateTelemetry();
    lastTelemetry = timestamp;
  }
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, width, height);
  for (const [x, y, a] of stars) {
    ctx.fillStyle = 'rgba(216,221,245,' + a + ')';
    ctx.fillRect(x * width + sinY * a * 21, y * height + camPitch * a * 15, a > .31 ? 1.4 : 1, 1);
  }
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  center = { x: width / 2, y: height / 2, r: Math.max(1, Math.min(width * .19, height * .218, 218)) };
  ctx.font = labelFont;
  const labelWidth = Math.min(146, width * .34);
  const safeOffset = Math.max(0, Math.min(width / 2 - Math.max(23, labelWidth / 2 + 6), height / 2 - 34));
  // Invert the maximum perspective displacement of a sphere of possible orbital positions.
  const safeUnits = safeOffset / center.r;
  const maxSafeOrbitR = Math.min(6, cameraDistance * safeUnits / Math.hypot(cameraDistance, safeUnits));
  const orbiting = board.challenges.filter((item) => item.status === 'running');
  const activeIds = new Set(orbiting.map((item) => item.id));
  for (const id of phases.keys()) if (!activeIds.has(id)) phases.delete(id);
  hit = orbiting.map((item, i, list) => {
    let theta = phases.get(item.id) ?? (i * tau / list.length + .26);
    if (!paused && selected !== item.id) theta = (theta + (.0006 + ((i * 7) % 11) * .00009) * tick) % tau;
    phases.set(item.id, theta);
    const fraction = .64 + (i % 4) * .12;
    const radius = Math.min(maxSafeOrbitR, Math.max(1.24, maxSafeOrbitR * fraction));
    const inclination = (i % 5 - 2) * .19;
    const p = orbit(theta, inclination, radius);
    const label = fitLabel(item.title, labelWidth);
    return { item, theta, radius, inclination, label, p, labelHalfWidth: ctx.measureText(label).width / 2 };
  }).sort((a, b) => a.p.z - b.p.z);
  const hovered = hover && !pointer?.dragged ? satelliteAt(hover.x, hover.y) : undefined;
  const rings = projectRings();
  for (const satellite of hit) if (satellite.p.z < 0) paintSatellite(satellite, satellite === hovered);
  paintRings(rings.rear);
  paintPlanet();
  paintRings(rings.front);
  for (const satellite of hit) if (satellite.p.z >= 0) paintSatellite(satellite, satellite === hovered);
  if (selected === null) positionPanel(center, center.r);
  else if (selected !== undefined) {
    const locked = hit.find(({ item }) => item.id === selected);
    if (locked) positionPanel(locked.p, 14, locked.labelHalfWidth);
    else if (board.challenges.some((item) => item.id === selected)) positionPanel(center, center.r);
  }
  requestAnimationFrame(frame);
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function challengeElapsed(item, now = Date.now()) {
  if (item?.status === 'running' && item.startedAt) {
    return (item.elapsedMs ?? 0) + Math.max(0, now - Date.parse(item.startedAt));
  }
  return item?.elapsedMs;
}

function formatElapsed(elapsed) {
  return Number.isFinite(elapsed) ? (Math.max(0, elapsed) / 1000).toFixed(1) + ' s' : '—';
}

function renderPanel() {
  elapsedField = undefined;
  panel.hidden = selected === undefined;
  if (panel.hidden) return;
  const item = board.challenges.find((item) => item.id === selected);
  const close = element('button', '×', 'close');
  close.setAttribute('aria-label', '关闭');
  close.onclick = () => select(undefined);
  const eyebrow = element('div', '', 'eyebrow');
  const dot = element('span', '', 'status-dot');
  if (item) dot.style.backgroundColor = colors[item.status] || colors.queued;
  eyebrow.append(dot, element('span', item
    ? [item.category || '—', item.status, 'ORBIT LOCKED'].join(' · ') : '任务调度'));
  const titleRow = element('div', '', 'title-row');
  titleRow.append(element('h2', item?.title || '调度总览'));
  if (item) titleRow.append(element('span', item.points == null ? '—' : item.points + ' pts', 'points'));
  panel.replaceChildren(eyebrow, close, titleRow);
  function section(label, value) {
    if (value) panel.append(element('h3', label), element('p', value));
  }
  if (!item) {
    const order = { running: 0, blocked: 1, solved: 2, queued: 3 };
    const sorted = [...board.challenges].sort(
      (a, b) => (order[a.status] ?? 4) - (order[b.status] ?? 4),
    );
    section('当前调度', board.challenges.length + ' 项 · ' + board.challenges.filter((ch) => ch.status === 'running').length
      + '/' + (board.settings?.maxActiveChallenges ?? '—') + ' 运行');
    for (const challenge of sorted) {
      const button = element('button', '', 'jump');
      const status = element('span', challenge.status);
      status.style.color = colors[challenge.status];
      button.append(element('span', challenge.title), status);
      button.onclick = () => select(challenge.id);
      panel.append(button);
    }
    return;
  }
  const details = element('dl', '', 'details');
  const elapsed = challengeElapsed(item);
  elapsedField = element('dd', formatElapsed(elapsed));
  for (const [label, value] of [
    ['Solver', element('dd', item.worker || '—')],
    ['Helpers', element('dd', (item.helpers || []).join('、') || '—')],
    ['耗时', elapsedField],
    ['Token', element('dd', item.tokens ?? '—')],
  ]) {
    const pair = element('div', '');
    pair.append(element('dt', label), value);
    details.append(pair);
  }
  panel.append(details);
  if (item.status === 'running' && elapsed >= board.settings?.perChallengeWallTimeMs)
    section('时限', '已达到单题时限');
  section('任务描述', item.description || '—');
  section('摘要', item.summary);
  const entries = element('ul', '');
  for (const [records, className] of [
    [ledger?.facts || [], 'ledger-entry'], [ledger?.hypotheses || [], 'ledger-entry hypothesis'],
  ]) {
    for (const entry of records) entries.append(element('li', entry.id + ' ' + (entry.summary || entry.title)
      + (entry.evidence ? ' · ' + entry.evidence : ''), className));
  }
  panel.append(element('h3', 'Ledger'), entries.childElementCount ? entries : element('p', '—'));
  const artifacts = element('ul', '', 'artifacts');
  for (const path of item.artifacts || []) artifacts.append(element('li', path));
  panel.append(element('h3', '产物路径'), artifacts.childElementCount ? artifacts : element('p', '—'));
}

async function loadLedger() {
  detailRequest?.abort();
  if (typeof selected !== 'string') return;
  const id = selected;
  const request = new AbortController();
  detailRequest = request;
  try {
    const query = '?challengeId=' + encodeURIComponent(id)
      + (requestedSessionId ? '&sessionId=' + encodeURIComponent(requestedSessionId) : '');
    const response = await fetch('/api/board' + query, { signal: request.signal });
    if (!response.ok) return;
    const value = await response.json();
    if (!request.signal.aborted && selected === id) {
      ledger = value.ledger;
      renderPanel();
    }
  } catch {
    // The live stream or the next selection can refresh the detail.
  }
}

function select(id) {
  selected = selected === id ? undefined : id;
  ledger = undefined;
  renderPanel();
  void loadLedger();
}

canvas.addEventListener('pointerdown', (event) => {
  if (pointer || event.button !== 0) return;
  pointer = { id: event.pointerId, x: event.clientX, y: event.clientY, pitch: targetPitch, yaw: targetYaw, dragged: false };
  canvas.setPointerCapture(pointer.id);
});
canvas.addEventListener('pointermove', (event) => {
  const rect = canvas.getBoundingClientRect();
  if (event.pointerType !== 'touch') hover = { x: event.clientX - rect.left, y: event.clientY - rect.top };
  if (pointer?.id !== event.pointerId) return;
  const dx = event.clientX - pointer.x, dy = event.clientY - pointer.y;
  if (!pointer.dragged && Math.hypot(dx, dy) < 5) return;
  pointer.dragged = true;
  targetYaw = pointer.yaw + dx * .007;
  targetPitch = clamp(pointer.pitch - dy * .006, -1.1, 1.1);
});
canvas.addEventListener('pointerup', (event) => {
  if (pointer?.id !== event.pointerId) return;
  const { dragged } = pointer;
  pointer = undefined;
  if (dragged) return;
  const rect = canvas.getBoundingClientRect();
  const x = event.clientX - rect.left, y = event.clientY - rect.top;
  const candidate = satelliteAt(x, y);
  select(candidate ? candidate.item.id : Math.hypot(x - center.x, y - center.y) <= center.r ? null : undefined);
});
canvas.addEventListener('pointerleave', () => { hover = undefined; });
canvas.addEventListener('lostpointercapture', (event) => { if (pointer?.id === event.pointerId) pointer = undefined; });
canvas.addEventListener('keydown', (event) => { if (event.key === 'Enter') select(null); });
document.addEventListener('keydown', (event) => { if (event.key === 'Escape') select(undefined); });

pauseButton.addEventListener('click', () => {
  paused = !paused;
  pauseButton.textContent = paused ? 'RESUME' : 'PAUSE';
});
document.getElementById('reset').addEventListener('click', () => {
  camYaw = targetYaw = defaultYaw;
  camPitch = targetPitch = defaultPitch;
  spin = helperTime = 0;
  phases.clear();
  select(undefined);
});

function sessionQuery() {
  return requestedSessionId ? '?sessionId=' + encodeURIComponent(requestedSessionId) : '';
}

function accept(value) {
  if (!value || typeof value !== 'object') return;
  const incomingSession = value.sessionId || boardSessionId;
  if (boardSessionId && incomingSession === boardSessionId && value.revision < board.revision) return;
  boardSessionId = incomingSession;
  if (!requestedSessionId && incomingSession) requestedSessionId = incomingSession;
  board = value;
  const ids = new Set(value.challenges.map((item) => item.id));
  for (const id of phases.keys()) if (!ids.has(id)) phases.delete(id);
  if (typeof selected === 'string' && !ids.has(selected)) selected = undefined;
  title.textContent = value.metadata.title;
  document.title = value.metadata.title;
  updateTelemetry();
  renderPanel();
  void loadLedger();
}

async function fetchBoardNow() {
  try {
    const response = await fetch('/api/board' + sessionQuery());
    if (response.ok) accept(await response.json());
  } catch {
    // Next SSE frame or fallback timer will retry.
  }
}

async function refreshSessions() {
  try {
    const response = await fetch('/api/sessions');
    if (!response.ok) return;
    const data = await response.json();
    const list = Array.isArray(data.sessions) ? data.sessions : [];
    const active = requestedSessionId || data.defaultSessionId || '';
    if (list.length > 1) {
      sessionSelect.hidden = false;
      sessionSelect.replaceChildren();
      for (const s of list) {
        const opt = document.createElement('option');
        opt.value = s.id;
        const solvedText = typeof s.solved === 'number' && typeof s.total === 'number'
          ? ' (' + s.solved + '/' + s.total + ')' : '';
        opt.textContent = (s.id === 'legacy' ? 'legacy' : s.id.slice(0, 8))
          + (s.title ? ' · ' + s.title : '') + solvedText;
        if (s.id === active) opt.selected = true;
        sessionSelect.append(opt);
      }
    } else {
      sessionSelect.hidden = true;
    }
  } catch {
    // Optional multi-session list failure does not block current board.
  }
}

function connectStream() {
  if (stream) stream.close();
  stream = new EventSource('/api/events' + sessionQuery());
  stream.onmessage = (event) => accept(JSON.parse(event.data));
  stream.onerror = () => {
    void fetchBoardNow();
  };
}

sessionSelect.addEventListener('change', () => {
  requestedSessionId = sessionSelect.value;
  boardSessionId = undefined;
  board = { metadata: {}, challenges: [], revision: -1 };
  selected = undefined;
  ledger = undefined;
  phases.clear();
  const nextUrl = new URL(location.href);
  if (requestedSessionId) nextUrl.searchParams.set('session', requestedSessionId);
  else nextUrl.searchParams.delete('session');
  nextUrl.searchParams.delete('sessionId');
  history.replaceState(null, '', nextUrl);
  connectStream();
  void fetchBoardNow();
});

connectStream();
void fetchBoardNow();
void refreshSessions();
setInterval(() => {
  if (!stream || stream.readyState !== 1) void fetchBoardNow();
}, 5_000);
setInterval(() => {
  void fetchBoardNow();
  void refreshSessions();
}, 15_000);
requestAnimationFrame(frame);
`;

export const boardHtml = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Saturn</title>
  <style>${styles}</style>
</head>
<body>
  <header>
    <div class="brand">
      <h1>Saturn</h1>
      <select id="session-select" hidden aria-label="切换会话"></select>
    </div>
    <div id="metrics">
      <span class="metric"><span class="metric-label">剩余</span><span class="metric-value">—</span></span>
      <span class="metric"><span class="metric-label">完成</span><span class="metric-value">00/00</span></span>
      <span class="metric"><span class="metric-label">运行</span><span class="metric-value">0</span></span>
      <span class="metric"><span class="metric-label">得分</span><span class="metric-value">0</span></span>
      <span class="metric"><span class="metric-label">消耗</span><span class="metric-value">0</span></span>
    </div>
  </header>
  <main id="orbit">
    <canvas tabindex="0" aria-label="任务星轨，按 Enter 打开调度总览"></canvas>
    <div id="controls" role="group" aria-label="星轨控制">
      <button id="pause" type="button">PAUSE</button>
      <button id="reset" type="button">RESET</button>
    </div>
    <section id="panel" aria-label="任务详情" hidden></section>
  </main>
  <script>${clientScript}</script>
</body>
</html>`;
