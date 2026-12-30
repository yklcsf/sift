// Pixel art in the header: a creature in front of a rift that opens while
// Sift is working. tools/make-icons.ps1 draws the icons from the same map.

const COLORS = {
  t: '#62d2bc', // sky
  T: '#a5ebdb', // bright sky
  s: '#f27a86', // ground
  S: '#f78d97', // light ground
  d: '#cf4e60', // dark ground
  c: '#f27a86', // antlers
  b: '#4a93c9', // body
  L: '#7fc0e6', // shine
  n: '#3575ab', // shade
  p: '#f78d97', // cheeks
  e: '#ffffff', // eye light
  k: '#1c2b4a', // eyes and mouth
  w: '#fff4e3', // edge of the rift
  g: '#8f4a86', // glow
  G: '#573068', // faint glow
};

const CREATURE = `
tttttttttttttttt
ttttcttttttctttt
ttctccttttccttct
ttcccttttttccctt
ttttbbbbbbbbtttt
tttbLLbbbbbbbttt
ttbLLbbbbbbbbbtt
ttbbbbbbbbbbbbtt
ttbekbbbbbbekbtt
ttbkkbbbbbbkkbtt
ttppbbbkkbbbpptt
ttbbbbbbbbbbbbtt
ttnbbbbbbbbbbntt
tttnnnnnnnnnnttt
Ssdnndssssdnndss
sSssssSsssssSsss`.trim().split('\n');

const WIDTH = 28;
const HEIGHT = 22;
const RIFT = { x: 17, y: 10, height: 10 };
/** Half the width of the rift in each step from closed to open. */
const STEPS = [0, 2, 4, 6, 8];
const SVG = 'http://www.w3.org/2000/svg';

function group(className, pixel) {
  const paths = new Map();
  for (let y = 0; y < HEIGHT; y++) {
    for (let x = 0; x < WIDTH; x++) {
      const key = pixel(x, y);
      if (key) paths.set(key, `${paths.get(key) ?? ''}M${x} ${y}h1v1h-1z`);
    }
  }
  const g = document.createElementNS(SVG, 'g');
  g.setAttribute('class', className);
  for (const [key, d] of paths) {
    const path = document.createElementNS(SVG, 'path');
    path.setAttribute('fill', COLORS[key]);
    path.setAttribute('d', d);
    g.append(path);
  }
  return g;
}

/** The world behind the rift: sky above, uneven growth below. */
function world(x, y) {
  const top = [13, 12, 13, 14, 13, 15, 14, 15, 14, 13, 14, 12, 11, 12][(x * 5) % 14];
  if (y > top) return 'ssSsdsSssds'[(x * x * 3 + y * y * 5 + x * y * 7) % 11];
  if (y === top) return 'S';
  return y < 6 ? 'T' : 't';
}

function insideRift(x, y, half) {
  const row = (y - RIFT.y) / RIFT.height;
  if (Math.abs(row) >= 1) return false;
  // Pairs of rows lean left and right in turn, like a crack.
  const lean = [1, 1, 0, 0, 2, 2, 1, 1, -1, -1, 0, 0, 1, 1, -1, -1, 0, 0, -1, -1, 0][y] ?? 0;
  const reach = half * Math.sqrt(1 - row * row);
  return Math.abs(x + 0.5 - RIFT.x - lean) <= Math.max(reach, 0.5);
}

function rift(half) {
  const distance = (x, y) => {
    for (let r = 0; r < 4; r++) {
      for (let dy = -r; dy <= r; dy++) {
        const dx = r - Math.abs(dy);
        if (insideRift(x + dx, y + dy, half) || insideRift(x - dx, y + dy, half)) return r;
      }
    }
    return 4;
  };
  return (x, y) => {
    const d = distance(x, y);
    // Closed, it is only a dim crack.
    if (half === 0) return d === 0 ? 'g' : d === 1 ? 'G' : null;
    return d === 0 ? world(x, y) : [null, 'w', 'g', 'G'][d] ?? null;
  };
}

function creature(rows) {
  return (x, y) => {
    const key = rows[y - (HEIGHT - rows.length)]?.[x];
    return key && !'tsSd'.includes(key) ? key : null;
  };
}

export function drawScene(svg) {
  const body = CREATURE.slice(0, 14);
  svg.setAttribute('viewBox', `0 0 ${WIDTH} ${HEIGHT}`);
  svg.append(
    ...STEPS.map((half, i) => group(`rift rift-${i}`, rift(half))),
    group('awake', creature(body)),
    group('asleep', creature(body.map((row) => row.replaceAll('ek', 'bb')))),
  );
}
