/**
 * Procedural Washi Paper Grain + Pixel-Art Spring/Twilight Horizon Canvas
 * Includes:
 * - Bayer-dithered pixel sky across Morning, Day, Sunset, and Night
 * - Animated Sun (left -> zenith -> right horizon) and Night-only Crescent Moon (from left)
 * - 4 small stationary clouds at the crest of Mt. Fuji with clear cloud-vs-snow shade separation
 * - Concave Mt. Fuji silhouette with radiating snow gullies, crater rim, and valley mist
 * - Left sakura tree, Torii gate, winding dirt footpath, Shinto shrine, 5-tier pagoda,
 *   distant glowing village huts & pine treeline, detailed stone tōrō lantern, wildflowers, and right plum blossom tree
 */
(function () {
  'use strict';

  const SKY_PALETTES = {
    morning: {
      skyTop: '#4c71a8',
      skyMid: '#8fb4d8',
      skyBot: '#f5d8c8',
      cloud: '#fff5e6',
      cloudShade: '#e4c2b5',
      mountain: '#5b6790',
      mountainShade: '#3d476b',
      mountainSnow: '#d6e6f7',
      mountainSnowShade: '#98b4d8',
      mist: '#d9d8e6',
      hillBack: '#4c783f',
      hillFront: '#2f5429',
      grassLit: '#6c9241',
      grassDeep: '#1e391b',
      pathCol: '#a67b56',
      pathEdge: '#7d593d',
      barkDark: '#261412',
      barkMid: '#432522',
      barkLight: '#633c36',
      blossomDeep: '#9f3452',
      blossomDark: '#c95070',
      blossomMid: '#f48fa9',
      blossomLight: '#ffc1d5',
      blossomSparkle: '#ffe9f0',
      petal: '#ffd8e3',
      sunCore: '#fff9d6',
      sunMid: '#ffd262',
      sunGlow: '#ffae42',
      starOpacity: 0,
      lanternOpacity: 0.2,
      sunT: 0.0,
      sunVisible: 1,
      moonVisible: 0
    },
    day: {
      skyTop: '#2c68b8',
      skyMid: '#68a9e3',
      skyBot: '#cfe8f7',
      cloud: '#ffffff',
      cloudShade: '#d8e7f4',
      mountain: '#536a92',
      mountainShade: '#394c6f',
      mountainSnow: '#d2e4f8',
      mountainSnowShade: '#92b2dc',
      mist: '#d7e7f5',
      hillBack: '#558442',
      hillFront: '#345e29',
      grassLit: '#79a648',
      grassDeep: '#213f1c',
      pathCol: '#b88b61',
      pathEdge: '#8a6445',
      barkDark: '#2a1614',
      barkMid: '#4a2925',
      barkLight: '#6c413b',
      blossomDeep: '#a63958',
      blossomDark: '#d15678',
      blossomMid: '#f796b2',
      blossomLight: '#ffc8da',
      blossomSparkle: '#fff0f5',
      petal: '#ffe3ec',
      sunCore: '#ffffff',
      sunMid: '#fff099',
      sunGlow: '#ffd452',
      starOpacity: 0,
      lanternOpacity: 0.05,
      sunT: 0.5,
      sunVisible: 1,
      moonVisible: 0
    },
    sunset: {
      skyTop: '#3e3569',
      skyMid: '#8a5586',
      skyBot: '#f09c7b',
      cloud: '#ffd4bc',
      cloudShade: '#d18a89',
      mountain: '#504b7a',
      mountainShade: '#353159',
      mountainSnow: '#cac4e4',
      mountainSnowShade: '#8b84b4',
      mist: '#c599a8',
      hillBack: '#536c36',
      hillFront: '#2b4520',
      grassLit: '#7a8f3d',
      grassDeep: '#1a2d14',
      pathCol: '#996a4a',
      pathEdge: '#6e4933',
      barkDark: '#231112',
      barkMid: '#3d2022',
      barkLight: '#593334',
      blossomDeep: '#8c2844',
      blossomDark: '#b84263',
      blossomMid: '#eb7594',
      blossomLight: '#ffb3c9',
      blossomSparkle: '#ffe0ea',
      petal: '#ffc6d6',
      sunCore: '#fff2bd',
      sunMid: '#ff9642',
      sunGlow: '#e84d35',
      starOpacity: 0,
      lanternOpacity: 0.9,
      sunT: 0.88,
      sunVisible: 1,
      moonVisible: 0
    },
    night: {
      skyTop: '#0b1024',
      skyMid: '#182447',
      skyBot: '#2b3b64',
      cloud: '#2b3c64',
      cloudShade: '#1b2747',
      mountain: '#1d2745',
      mountainShade: '#121930',
      mountainSnow: '#6b82b5',
      mountainSnowShade: '#425685',
      mist: '#243359',
      hillBack: '#192d22',
      hillFront: '#111f17',
      grassLit: '#23402d',
      grassDeep: '#0a140e',
      pathCol: '#36323a',
      pathEdge: '#232029',
      barkDark: '#160d11',
      barkMid: '#26181f',
      barkLight: '#3a2630',
      blossomDeep: '#352040',
      blossomDark: '#523461',
      blossomMid: '#734d85',
      blossomLight: '#976ea8',
      blossomSparkle: '#c49fd4',
      petal: '#a8b8ff',
      sunCore: '#ff9e4a',
      sunMid: '#d9573b',
      sunGlow: '#912c2a',
      starOpacity: 1,
      lanternOpacity: 1,
      sunT: 1.18,
      sunVisible: 0,
      moonVisible: 1
    }
  };

  function hexToRgb(hex) {
    const h = hex.replace('#', '');
    return [
      parseInt(h.slice(0, 2), 16),
      parseInt(h.slice(2, 4), 16),
      parseInt(h.slice(4, 6), 16)
    ];
  }

  function lerpRgb(hexA, hexB, t) {
    const a = hexToRgb(hexA);
    const b = hexToRgb(hexB);
    return [
      Math.round(a[0] + (b[0] - a[0]) * t),
      Math.round(a[1] + (b[1] - a[1]) * t),
      Math.round(a[2] + (b[2] - a[2]) * t)
    ];
  }

  function rgbStr(c) {
    return `rgb(${c[0]},${c[1]},${c[2]})`;
  }

  function lerpColor(hexA, hexB, t) {
    return rgbStr(lerpRgb(hexA, hexB, t));
  }

  function lerp(a, b, t) {
    return a + (b - a) * t;
  }

  function easeInOut(t) {
    return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
  }

  function getSunCoords(t) {
    if (t <= 0) {
      const rise = Math.max(-0.25, t) / -0.25;
      return {
        x: Math.round(lerp(126, 66, rise)),
        y: Math.round(lerp(32, 136, rise))
      };
    }
    if (t <= 0.5) {
      const k = t / 0.5;
      const e = Math.sin((k * Math.PI) / 2);
      return {
        x: Math.round(lerp(126, 184, k)),
        y: Math.round(lerp(32, 20, e))
      };
    }
    if (t <= 0.88) {
      const k = (t - 0.5) / 0.38;
      return {
        x: Math.round(lerp(184, 218, k)),
        y: Math.round(lerp(20, 66, k * k))
      };
    }
    const sink = (t - 0.88) / 0.30;
    return {
      x: Math.round(lerp(218, 240, sink)),
      y: Math.round(lerp(66, 136, sink))
    };
  }

  function generateWashiTile() {
    const c = document.createElement('canvas');
    c.width = 96;
    c.height = 96;
    const ctx = c.getContext('2d');
    if (!ctx) return;

    ctx.fillStyle = '#f4f0e7';
    ctx.fillRect(0, 0, 96, 96);

    let seed = 42;
    function rand() {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    }

    for (let i = 0; i < 420; i++) {
      const x = Math.floor(rand() * 96);
      const y = Math.floor(rand() * 96);
      const dark = rand() > 0.45;
      ctx.fillStyle = dark ? 'rgba(38, 35, 35, 0.035)' : 'rgba(255, 255, 255, 0.45)';
      ctx.fillRect(x, y, rand() > 0.7 ? 2 : 1, 1);
    }

    document.documentElement.style.setProperty('--washi', `url(${c.toDataURL('image/png')})`);
  }

  function drawPixelDisc(ctx, cx, cy, r, color) {
    ctx.fillStyle = color;
    for (let dy = -r; dy <= r; dy++) {
      for (let dx = -r; dx <= r; dx++) {
        if (dx * dx + dy * dy <= r * r + 0.5) {
          ctx.fillRect(cx + dx, cy + dy, 1, 1);
        }
      }
    }
  }

  /**
   * Computes normalized walkpath center X and half-width at vertical pixel row py.
   */
  function getWalkpathAt(py, pxH) {
    const k = Math.max(0, Math.min(1, (py - 121) / (pxH - 121)));
    const pathX = Math.round(lerp(34, 92, k) + Math.sin(k * 4.5) * 6);
    const pathHalf = Math.round(lerp(4, 15, k));
    return { pathX, pathHalf };
  }

  /**
   * Projects a directional pixel shadow away from (lightX, lightY) across the terrain.
   */
  function drawCastShadow(ctx, baseX, baseY, objHeight, baseWidth, lightX, lightY, strength) {
    if (strength <= 0.03) return;
    const alt = Math.max(18, baseY - lightY);
    const skewPerY = clampNum((baseX - lightX) / (alt * 1.4), -1.65, 1.65);
    const shadowRows = Math.max(3, Math.round(clampNum((objHeight * 24) / alt, 3, 18)));

    ctx.save();
    for (let r = 0; r < shadowRows; r++) {
      const k = r / shadowRows;
      const sy = baseY + r;
      if (sy >= 168) break;
      const sx = Math.round(baseX + skewPerY * r * 1.45);
      const sw = Math.max(2, Math.round(baseWidth * (1 - k * 0.45)));
      ctx.fillStyle = `rgba(10, 14, 22, ${(strength * (1 - k * 0.55)).toFixed(2)})`;
      ctx.fillRect(sx - Math.floor(sw / 2), sy, sw, 1);
    }
    ctx.restore();
  }

  function clampNum(v, min, max) {
    return Math.max(min, Math.min(max, v));
  }

  /**
   * Draws an ornate Japanese promenade street lamp (Gaitō) with:
   * - Granite pedestal, tapered fluted post with directional sun/moon rim highlight
   * - Brass-trimmed paper lantern cage, hipped eave roof & finial
   * - Warm amber radial illumination spill onto the walkpath & nearby grass at dusk/night
   */
  function drawStreetLamp(ctx, x, baseY, scale, lanternOpacity, lightX, rimColor) {
    const h = Math.round(23 * scale);
    const postH = Math.round(13 * scale);
    const postW = scale >= 0.9 ? 2 : 1;
    const headY = baseY - h;
    const litLeft = lightX < x;

    // 1. Warm radial lantern light spill onto ground & air (strongest Sunset/Night)
    if (lanternOpacity > 0.08) {
      const lanternCY = headY + Math.round(5 * scale);
      ctx.save();
      ctx.globalAlpha = lanternOpacity * 0.16;
      drawPixelDisc(ctx, x, lanternCY, Math.round(11 * scale), '#ffbd52');
      ctx.globalAlpha = lanternOpacity * 0.24;
      drawPixelDisc(ctx, x, lanternCY, Math.round(6 * scale), '#ffe38c');
      // Ground light pool directly on walkpath beside the lamp base
      ctx.globalAlpha = lanternOpacity * 0.22;
      for (let dy = -2; dy <= 3; dy++) {
        const w = Math.round((11 - Math.abs(dy) * 2) * scale);
        ctx.fillStyle = '#ffcb6b';
        ctx.fillRect(x - w - Math.round(4 * scale), baseY + dy, w * 2, 1);
      }
      ctx.restore();
    }

    // 2. Stepped stone pedestal base
    const pedW = Math.max(4, Math.round(6 * scale));
    ctx.fillStyle = '#40424a';
    ctx.fillRect(x - Math.floor(pedW / 2), baseY - 2, pedW, 3);
    ctx.fillStyle = litLeft ? rimColor : '#5e616b';
    ctx.fillRect(x - Math.floor(pedW / 2), baseY - 2, 1, 2);

    // 3. Fluted dark iron post with directional sun/moon highlight on facing edge
    ctx.fillStyle = '#23252c';
    ctx.fillRect(x - Math.floor(postW / 2), baseY - 2 - postH, postW, postH);
    ctx.fillStyle = rimColor;
    ctx.fillRect(litLeft ? x - Math.floor(postW / 2) : x + Math.floor(postW / 2), baseY - 2 - postH, 1, postH);

    // Bracket crossbar under lantern box
    const boxW = Math.max(4, Math.round(6 * scale));
    const boxH = Math.max(4, Math.round(5 * scale));
    const boxY = baseY - 2 - postH - boxH;
    ctx.fillStyle = '#2e2b30';
    ctx.fillRect(x - Math.floor(boxW / 2) - 1, boxY + boxH, boxW + 2, 1);

    // 4. Shoji-paper lantern housing + glowing warm core + iron lattice bar
    ctx.fillStyle = '#2a2224';
    ctx.fillRect(x - Math.floor(boxW / 2), boxY, boxW, boxH);
    ctx.fillStyle = lerpColor('#d8cfb8', '#ffd873', lanternOpacity);
    ctx.fillRect(x - Math.floor(boxW / 2) + 1, boxY + 1, Math.max(2, boxW - 2), Math.max(2, boxH - 2));
    if (lanternOpacity > 0.35 && boxW >= 5) {
      ctx.fillStyle = '#fff9d6';
      ctx.fillRect(x - 1, boxY + 2, 2, 2);
    }
    // Delicate central frame strut
    ctx.fillStyle = '#33292b';
    ctx.fillRect(x, boxY + 1, 1, boxH - 2);

    // 5. Sweeping hipped roof cap + brass finial + directional roof rim light
    const roofW = boxW + 4;
    ctx.fillStyle = '#20222b';
    ctx.fillRect(x - Math.floor(roofW / 2), boxY - 1, roofW, 2);
    ctx.fillRect(x - Math.floor(boxW / 2), boxY - 3, boxW, 2);
    ctx.fillStyle = rimColor;
    ctx.fillRect(litLeft ? x - Math.floor(roofW / 2) : x + Math.floor(roofW / 2) - 2, boxY - 1, 2, 1);
    ctx.fillStyle = '#d9ae4c';
    ctx.fillRect(x, boxY - 4, 1, 1);
  }

  // Detailed multi-tone pixel plum/cherry blossom tree sprite
  function drawPlumBlossomTree(ctx, rootX, groundY, pal, tick, scale = 1) {
    const trunkH = Math.round(52 * scale);
    for (let dy = 0; dy <= trunkH; dy++) {
      const y = groundY - dy;
      const frac = dy / trunkH;
      const centerOffset = Math.round((Math.sin(frac * Math.PI * 1.15) * 4 - frac * 3) * scale);
      const rootFlare = dy < 16 * scale ? Math.pow((16 * scale - dy) / (16 * scale), 1.8) * 9 * scale : 0;
      const halfW = Math.max(2, Math.round(3.5 * scale + rootFlare));
      const cx = rootX + centerOffset;

      for (let dx = -halfW; dx <= halfW; dx++) {
        if (dx > halfW - 2) {
          ctx.fillStyle = pal.barkDark;
        } else if (dx < -halfW + 2 && (dy + dx) % 3 !== 0) {
          ctx.fillStyle = pal.barkLight;
        } else {
          ctx.fillStyle = pal.barkMid;
        }
        ctx.fillRect(cx + dx, y, 1, 1);
      }

      if (dy < 5 * scale) {
        ctx.fillStyle = pal.barkDark;
        ctx.fillRect(cx - halfW - Math.round(5 * scale - dy), y, 2, 1);
        ctx.fillRect(cx + halfW + Math.round(4 * scale - dy), y, 2, 1);
      }
    }

    const branches = [
      { x0: rootX - Math.round(2 * scale), y0: groundY - Math.round(46 * scale), x1: rootX - Math.round(26 * scale), y1: groundY - Math.round(62 * scale), t: Math.max(1, Math.round(3 * scale)) },
      { x0: rootX - Math.round(11 * scale), y0: groundY - Math.round(52 * scale), x1: rootX - Math.round(16 * scale), y1: groundY - Math.round(64 * scale), t: Math.max(1, Math.round(2 * scale)) },
      { x0: rootX - Math.round(1 * scale), y0: groundY - Math.round(49 * scale), x1: rootX + Math.round(4 * scale), y1: groundY - Math.round(64 * scale), t: Math.max(1, Math.round(2 * scale)) },
      { x0: rootX + Math.round(1 * scale), y0: groundY - Math.round(46 * scale), x1: rootX + Math.round(20 * scale), y1: groundY - Math.round(61 * scale), t: Math.max(1, Math.round(3 * scale)) }
    ];
    branches.forEach((br) => {
      const steps = Math.max(10, Math.round(26 * scale));
      for (let i = 0; i <= steps; i++) {
        const k = i / steps;
        const bx = Math.round(lerp(br.x0, br.x1, k));
        const by = Math.round(lerp(br.y0, br.y1, k));
        const thickness = Math.max(1, Math.round(lerp(br.t, 1, k)));
        ctx.fillStyle = pal.barkDark;
        ctx.fillRect(bx, by, thickness, thickness);
        ctx.fillStyle = pal.barkMid;
        ctx.fillRect(bx, by - 1, thickness, 1);
      }
    });

    const canopyCenterX = rootX - Math.round(6 * scale);
    const canopyCenterY = groundY - Math.round(76 * scale);

    const puffs = [
      { dx: -36, dy: 12, rx: 14, ry: 7, layer: 'low' },
      { dx: -20, dy: 14, rx: 16, ry: 8, layer: 'low' },
      { dx: 0, dy: 15, rx: 15, ry: 8, layer: 'low' },
      { dx: 18, dy: 13, rx: 16, ry: 8, layer: 'low' },
      { dx: 31, dy: 10, rx: 12, ry: 7, layer: 'low' },
      { dx: -44, dy: 6, rx: 14, ry: 7, layer: 'mid' },
      { dx: -26, dy: 2, rx: 18, ry: 11, layer: 'mid' },
      { dx: -4, dy: 0, rx: 21, ry: 13, layer: 'mid' },
      { dx: 18, dy: 2, rx: 17, ry: 11, layer: 'mid' },
      { dx: 30, dy: 4, rx: 13, ry: 8, layer: 'mid' },
      { dx: -16, dy: -11, rx: 15, ry: 9, layer: 'top' },
      { dx: 2, dy: -15, rx: 17, ry: 10, layer: 'top' },
      { dx: 16, dy: -9, rx: 13, ry: 8, layer: 'top' },
      { dx: 1, dy: -22, rx: 11, ry: 6, layer: 'top' }
    ];

    const minX = Math.round(-62 * scale);
    const maxX = Math.round(48 * scale);
    const minY = Math.round(-30 * scale);
    const maxY = Math.round(26 * scale);

    for (let dy = minY; dy <= maxY; dy++) {
      for (let dx = minX; dx <= maxX; dx++) {
        const sdx = dx / scale;
        const sdy = dy / scale;
        let hit = false;
        let topWeight = 0;

        for (let p = 0; p < puffs.length; p++) {
          const pf = puffs[p];
          const ndx = (sdx - pf.dx) / pf.rx;
          const ndy = (sdy - pf.dy) / pf.ry;
          const d2 = ndx * ndx + ndy * ndy;
          const edgeNoise =
            Math.sin(sdx * 0.72 + sdy * 0.55 + p) * 0.14 +
            Math.cos(sdx * 1.15 - sdy * 0.9) * 0.10;
          if (d2 + edgeNoise <= 1.0) {
            hit = true;
            if (pf.layer === 'top') topWeight = Math.max(topWeight, 2);
            else if (pf.layer === 'mid') topWeight = Math.max(topWeight, 1);
          }
        }

        if (!hit) continue;

        const px = canopyCenterX + dx;
        const py = canopyCenterY + dy;

        const crevice =
          (sdy > 9) ||
          (sdy > 4 && sdx > -12 && sdx < 8 && Math.abs(Math.sin(sdx * 0.28 + sdy * 0.35)) > 0.74) ||
          (sdy > -4 && sdy < 4 && sdx > -34 && sdx < -18 && Math.abs(sdy - 1) <= 1) ||
          (sdy > -5 && sdy < 2 && sdx > 4 && sdx < 22 && Math.abs(sdy + 2) <= 1);

        const hash = Math.abs((dx * 73 + dy * 137 + dx * dy * 19) % 29);

        if (sdy > 13 || (crevice && sdy > 7)) {
          ctx.fillStyle = pal.blossomDeep;
        } else if (crevice || sdy > 8) {
          ctx.fillStyle = pal.blossomDark;
        } else if (topWeight === 2 && sdy < -10 && hash < 7) {
          ctx.fillStyle = pal.blossomSparkle;
        } else if (sdy < -3 || (topWeight >= 1 && hash < 8)) {
          ctx.fillStyle = hash < 3 ? pal.blossomSparkle : pal.blossomLight;
        } else {
          ctx.fillStyle = hash === 0 ? pal.blossomLight : pal.blossomMid;
        }

        ctx.fillRect(px, py, 1, 1);
      }
    }

    if (scale >= 0.8) {
      const strayPixels = [
        [-58, 7], [-55, 4], [-42, -5], [-33, -13], [-12, -24], [14, -22], [29, -11], [41, -1],
        [-50, 14], [-38, 19], [-27, 23], [-21, 20], [-14, 24], [-46, 26], [-32, 31], [-18, 29],
        [-24, 37], [-11, 35], [-4, 27], [-8, 43], [-2, 49]
      ];
      strayPixels.forEach(([sx, sy], i) => {
        const sway = (i % 3 === 0) ? Math.round(Math.sin(tick * 0.04 + i) * 1) : 0;
        ctx.fillStyle = i % 4 === 0 ? pal.blossomSparkle : i % 2 === 0 ? pal.blossomLight : pal.blossomMid;
        ctx.fillRect(canopyCenterX + sx + sway, canopyCenterY + sy, i % 5 === 0 ? 2 : 1, 1);
      });
    }
  }

  function initPixelHorizon(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return null;

    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    const paramSky = new URLSearchParams(window.location.search).get('sky');
    const initialMode = SKY_PALETTES[paramSky] ? paramSky : 'sunset';

    let fromMode = initialMode;
    let targetMode = initialMode;
    let animStart = null;
    const TRANSITION_MS = 1250;

    const pxW = 384;
    const pxH = 168;
    canvas.width = pxW;
    canvas.height = pxH;

    const petals = Array.from({ length: 58 }, (_, i) => ({
      x: (i * 31) % pxW,
      y: (i * 19) % pxH,
      vx: -0.22 - (i % 4) * 0.06,
      vy: 0.14 + (i % 3) * 0.05,
      size: i % 5 === 0 ? 2 : 1
    }));

    const stars = Array.from({ length: 48 }, (_, i) => ({
      x: (i * 53 + 17) % pxW,
      y: (i * 23 + 7) % 82,
      phase: i * 0.7
    }));

    function drawPixelScene(tick, now) {
      let rawT = 1;
      if (animStart !== null && fromMode !== targetMode) {
        rawT = Math.min(1, (now - animStart) / TRANSITION_MS);
        if (rawT >= 1) {
          fromMode = targetMode;
          animStart = null;
        }
      }
      const t = easeInOut(rawT);

      const a = SKY_PALETTES[fromMode] || SKY_PALETTES.sunset;
      const b = SKY_PALETTES[targetMode] || SKY_PALETTES.sunset;

      const skyTopRgb = lerpRgb(a.skyTop, b.skyTop, t);
      const skyMidRgb = lerpRgb(a.skyMid, b.skyMid, t);
      const skyBotRgb = lerpRgb(a.skyBot, b.skyBot, t);
      const skyTop = rgbStr(skyTopRgb);

      const cloudCol = lerpColor(a.cloud, b.cloud, t);
      const cloudShadeCol = lerpColor(a.cloudShade, b.cloudShade, t);
      const mountainCol = lerpColor(a.mountain, b.mountain, t);
      const mountainShadeCol = lerpColor(a.mountainShade, b.mountainShade, t);
      const mountainSnowCol = lerpColor(a.mountainSnow, b.mountainSnow, t);
      const mountainSnowShadeCol = lerpColor(a.mountainSnowShade, b.mountainSnowShade, t);
      const mistCol = lerpColor(a.mist, b.mist, t);
      const hillBackCol = lerpColor(a.hillBack, b.hillBack, t);
      const hillFrontCol = lerpColor(a.hillFront, b.hillFront, t);
      const grassLitCol = lerpColor(a.grassLit, b.grassLit, t);
      const grassDeepCol = lerpColor(a.grassDeep, b.grassDeep, t);
      const pathCol = lerpColor(a.pathCol, b.pathCol, t);
      const pathEdgeCol = lerpColor(a.pathEdge, b.pathEdge, t);

      const treePalette = {
        barkDark: lerpColor(a.barkDark, b.barkDark, t),
        barkMid: lerpColor(a.barkMid, b.barkMid, t),
        barkLight: lerpColor(a.barkLight, b.barkLight, t),
        blossomDeep: lerpColor(a.blossomDeep, b.blossomDeep, t),
        blossomDark: lerpColor(a.blossomDark, b.blossomDark, t),
        blossomMid: lerpColor(a.blossomMid, b.blossomMid, t),
        blossomLight: lerpColor(a.blossomLight, b.blossomLight, t),
        blossomSparkle: lerpColor(a.blossomSparkle, b.blossomSparkle, t)
      };

      const petalCol = lerpColor(a.petal, b.petal, t);
      const sunCoreCol = lerpColor(a.sunCore, b.sunCore, t);
      const sunMidCol = lerpColor(a.sunMid, b.sunMid, t);
      const sunGlowCol = lerpColor(a.sunGlow, b.sunGlow, t);

      const starOpacity = lerp(a.starOpacity, b.starOpacity, t);
      const lanternOpacity = lerp(a.lanternOpacity, b.lanternOpacity, t);
      const moonVisible = lerp(a.moonVisible, b.moonVisible, t);

      let sunT;
      let sunAlpha;
      if (fromMode === 'night' && targetMode !== 'night') {
        sunT = lerp(-0.24, b.sunT, t);
        sunAlpha = Math.min(1, t * 1.4);
      } else {
        sunT = lerp(a.sunT, b.sunT, t);
        sunAlpha = lerp(a.sunVisible, b.sunVisible, t);
      }
      const sunPos = getSunCoords(sunT);
      const moonX = Math.round(lerp(66, 146, moonVisible));
      const moonY = Math.round(lerp(126, 30, moonVisible));

      // Active directional light source (transitions cleanly between Sun and Night Moon)
      const useMoonLight = moonVisible > 0.45 && sunAlpha < 0.45;
      const lightX = useMoonLight ? moonX : sunPos.x;
      const lightY = useMoonLight ? moonY : sunPos.y;
      const shadowStrength = useMoonLight
        ? 0.34 * moonVisible
        : clampNum(0.36 * sunAlpha + (sunPos.y > 42 ? 0.08 : 0), 0.12, 0.46);
      const rimColor = useMoonLight
        ? '#9bb4e8'
        : lerpColor(a.sunMid, b.sunMid, t);

      // 1. Stepped + Bayer-dithered pixel sky gradient (12 horizon bands for classic pixel texture)
      const skyBands = 14;
      const skyBottom = 122;
      for (let bIdx = 0; bIdx < skyBands; bIdx++) {
        const y0 = Math.floor((bIdx / skyBands) * skyBottom);
        const y1 = Math.floor(((bIdx + 1) / skyBands) * skyBottom);
        const k = bIdx / (skyBands - 1);
        const c0 = k < 0.5 ? skyTopRgb : skyMidRgb;
        const c1 = k < 0.5 ? skyMidRgb : skyBotRgb;
        const local = k < 0.5 ? k * 2 : (k - 0.5) * 2;
        const r = Math.round(c0[0] + (c1[0] - c0[0]) * local);
        const g = Math.round(c0[1] + (c1[1] - c0[1]) * local);
        const bl = Math.round(c0[2] + (c1[2] - c0[2]) * local);
        ctx.fillStyle = `rgb(${r},${g},${bl})`;
        ctx.fillRect(0, y0, pxW, y1 - y0);

        // Checkerboard dither strip at band seam
        if (bIdx < skyBands - 1) {
          const nk = (bIdx + 1) / (skyBands - 1);
          const nc0 = nk < 0.5 ? skyTopRgb : skyMidRgb;
          const nc1 = nk < 0.5 ? skyMidRgb : skyBotRgb;
          const nloc = nk < 0.5 ? nk * 2 : (nk - 0.5) * 2;
          const nr = Math.round(nc0[0] + (nc1[0] - nc0[0]) * nloc);
          const ng = Math.round(nc0[1] + (nc1[1] - nc0[1]) * nloc);
          const nbl = Math.round(nc0[2] + (nc1[2] - nc0[2]) * nloc);
          ctx.fillStyle = `rgb(${nr},${ng},${nbl})`;
          for (let dx = 0; dx < pxW; dx += 2) {
            ctx.fillRect(dx + (y1 % 2), y1 - 1, 1, 1);
          }
        }
      }

      // Twinkling night stars
      if (starOpacity > 0.02) {
        stars.forEach((s) => {
          const twinkle = 0.4 + 0.6 * Math.abs(Math.sin(tick * 0.025 + s.phase));
          ctx.fillStyle = `rgba(255, 250, 238, ${(twinkle * starOpacity).toFixed(2)})`;
          ctx.fillRect(s.x, s.y, 1, 1);
        });
      }

      // 2. Four small stationary clouds nestled cleanly at the crest of Mt. Fuji
      const crestClouds = [
        { x: 134, y: 55, w: 20, puffs: [[5, -2, 3], [11, -3, 4], [15, -1, 3]] },
        { x: 162, y: 49, w: 22, puffs: [[5, -2, 3], [11, -4, 4], [17, -2, 3]] },
        { x: 190, y: 52, w: 22, puffs: [[5, -2, 4], [11, -3, 4], [16, -1, 3]] },
        { x: 212, y: 48, w: 16, puffs: [[4, -1, 3], [9, -3, 3], [13, -1, 2]] }
      ];
      crestClouds.forEach((cl) => {
        ctx.fillStyle = cloudShadeCol;
        ctx.fillRect(cl.x + 1, cl.y + 1, cl.w - 2, 2);
        cl.puffs.forEach(([px, py, r]) => drawPixelDisc(ctx, cl.x + px, cl.y + py + 1, r, cloudShadeCol));
        ctx.fillStyle = cloudCol;
        ctx.fillRect(cl.x, cl.y, cl.w, 2);
        cl.puffs.forEach(([px, py, r]) => drawPixelDisc(ctx, cl.x + px, cl.y + py, r, cloudCol));
      });

      // 3. Sun (left -> zenith -> right) & Night-Only Crescent Moon (from left)
      if (sunAlpha > 0.02 && sunPos.y < 132) {
        ctx.save();
        ctx.globalAlpha = sunAlpha * 0.24;
        drawPixelDisc(ctx, sunPos.x, sunPos.y, 16, sunGlowCol);
        ctx.globalAlpha = sunAlpha * 0.48;
        drawPixelDisc(ctx, sunPos.x, sunPos.y, 12, sunMidCol);
        ctx.globalAlpha = sunAlpha;
        drawPixelDisc(ctx, sunPos.x, sunPos.y, 8, sunMidCol);
        drawPixelDisc(ctx, sunPos.x, sunPos.y, 6, sunCoreCol);
        ctx.restore();
      }

      if (moonVisible > 0.02) {
        ctx.save();
        ctx.globalAlpha = moonVisible * 0.22;
        drawPixelDisc(ctx, moonX, moonY, 11, '#b9c9ff');
        ctx.globalAlpha = moonVisible;
        drawPixelDisc(ctx, moonX, moonY, 7, '#fff5d4');
        drawPixelDisc(ctx, moonX + 3, moonY - 1, 6, skyTop);
        ctx.restore();
      }

      // 4. Sweeping Concave Mt. Fuji Silhouette with Dynamic Sun/Moon Slope Shading & Valley Mist
      const mPeakX = 180;
      const mTopY = 55;
      const mBotY = 117;
      // Positive -> light on right (Sunset); Negative -> light on left (Morning/Moon)
      const lightSideBias = clampNum((lightX - mPeakX) / 48, -1, 1);

      for (let y = mTopY; y <= mBotY; y++) {
        const p = (y - mTopY) / (mBotY - mTopY);
        const halfW = Math.floor(11 + Math.pow(p, 1.32) * 124);
        for (let x = mPeakX - halfW; x <= mPeakX + halfW; x++) {
          const dx = x - mPeakX;
          const angleNorm = dx / Math.max(1, halfW);

          const ridgeWave =
            Math.cos(angleNorm * 7.5) * 5.5 +
            Math.sin(angleNorm * 16.0 + 0.8) * 3.0;
          const snowLimit = mTopY + 13 + Math.round(ridgeWave);

          const ribShadow = Math.sin(angleNorm * 14.0 - p * 2.5) > 0.45;
          // Shade whichever slope faces AWAY from the active Sun or Moon
          const facingAway =
            (lightSideBias < -0.15 && (angleNorm > 0.06 || (angleNorm > -0.25 && ribShadow))) ||
            (lightSideBias > 0.15 && (angleNorm < -0.06 || (angleNorm < 0.25 && ribShadow))) ||
            (Math.abs(lightSideBias) <= 0.15 && ribShadow && Math.abs(angleNorm) > 0.18);

          if (y <= snowLimit) {
            if (y >= snowLimit - 1 || facingAway) {
              ctx.fillStyle = mountainSnowShadeCol;
            } else {
              ctx.fillStyle = mountainSnowCol;
            }
          } else if (y > mBotY - 6 && ((x + y) % 2 === 0)) {
            ctx.fillStyle = mistCol;
          } else {
            ctx.fillStyle = facingAway ? mountainShadeCol : mountainCol;
          }
          ctx.fillRect(x, y, 1, 1);
        }
      }

      // 5. Distant Treeline & Glowing Village Huts along Mountain Base (y ≈ 108..116)
      const pinePositions = [118, 128, 136, 152, 164, 174, 196, 206, 218, 232, 248, 260];
      pinePositions.forEach((px, idx) => {
        const h = 5 + (idx % 3) * 2;
        ctx.fillStyle = grassDeepCol;
        for (let row = 0; row < h; row++) {
          const w = 1 + Math.floor(row * 0.9);
          ctx.fillRect(px - Math.floor(w / 2), 114 - h + row, w, 1);
        }
      });

      const huts = [
        { x: 142, y: 112, w: 9 },
        { x: 184, y: 112, w: 10 },
        { x: 222, y: 112, w: 8 }
      ];
      huts.forEach((ht) => {
        ctx.fillStyle = '#242228';
        ctx.fillRect(ht.x - 1, ht.y - 3, ht.w + 2, 2); // pitched roof
        ctx.fillRect(ht.x + 1, ht.y - 4, ht.w - 2, 1);
        ctx.fillStyle = '#e8dec9';
        ctx.fillRect(ht.x, ht.y - 1, ht.w, 4); // plaster wall
        ctx.fillStyle = lerpColor('#cbbba2', '#ffd36b', lanternOpacity);
        ctx.fillRect(ht.x + 2, ht.y, ht.w - 4, 2); // warm shoji glow
      });

      // 6. Distant Moss Meadow Slope
      ctx.fillStyle = hillBackCol;
      for (let x = 0; x < pxW; x++) {
        const h = 115 + Math.floor(Math.sin(x * 0.024) * 4);
        ctx.fillRect(x, h, 1, pxH - h);
      }

      // 7. Smaller Left Cherry Blossom Tree framing the Torii & Shrine
      drawPlumBlossomTree(ctx, 18, 121, treePalette, tick, 0.56);

      // 8. Shinto Shrine Pavilion (Honden) on Left Side + 5-Tier Pagoda + Torii Gate
      const shX = 52;
      const shBaseY = 119;
      ctx.fillStyle = '#5d5a58';
      ctx.fillRect(shX, shBaseY - 4, 34, 5);
      ctx.fillStyle = '#797572';
      ctx.fillRect(shX + 1, shBaseY - 5, 32, 1);
      ctx.fillStyle = '#4e3124';
      ctx.fillRect(shX + 12, shBaseY - 3, 10, 4);
      ctx.fillStyle = '#efe7d6';
      ctx.fillRect(shX + 3, shBaseY - 15, 28, 10);
      ctx.fillStyle = '#3d221c';
      ctx.fillRect(shX + 13, shBaseY - 13, 8, 8);
      ctx.fillStyle = lerpColor('#cbbba2', '#ffcf70', lanternOpacity);
      ctx.fillRect(shX + 15, shBaseY - 11, 4, 4);
      ctx.fillRect(shX + 6, shBaseY - 13, 2, 3);
      ctx.fillRect(shX + 26, shBaseY - 13, 2, 3);
      ctx.fillStyle = '#c9412e';
      ctx.fillRect(shX + 3, shBaseY - 16, 2, 11);
      ctx.fillRect(shX + 11, shBaseY - 16, 2, 11);
      ctx.fillRect(shX + 21, shBaseY - 16, 2, 11);
      ctx.fillRect(shX + 29, shBaseY - 16, 2, 11);
      ctx.fillRect(shX + 2, shBaseY - 16, 30, 2);
      ctx.fillStyle = '#252936';
      ctx.fillRect(shX - 3, shBaseY - 18, 40, 2);
      ctx.fillRect(shX, shBaseY - 21, 34, 3);
      ctx.fillRect(shX + 4, shBaseY - 24, 26, 3);
      ctx.fillRect(shX + 8, shBaseY - 26, 18, 2);
      ctx.fillStyle = '#3e455c';
      ctx.fillRect(shX + 2, shBaseY - 20, 30, 1);
      ctx.fillRect(shX + 6, shBaseY - 23, 22, 1);
      ctx.fillStyle = '#e5b94c';
      ctx.fillRect(shX + 7, shBaseY - 27, 20, 1);
      ctx.fillRect(shX + 5, shBaseY - 28, 2, 2);
      ctx.fillRect(shX + 27, shBaseY - 28, 2, 2);
      ctx.fillRect(shX + 16, shBaseY - 29, 2, 2);
      ctx.fillStyle = '#fbfbf8';
      ctx.fillRect(shX + 14, shBaseY - 15, 1, 2);
      ctx.fillRect(shX + 17, shBaseY - 15, 1, 2);
      ctx.fillRect(shX + 20, shBaseY - 15, 1, 2);

      // Five-tier pixel pagoda beside shrine
      const pgX = 104;
      const tiers = [
        [88, 18, 5],
        [94, 16, 5],
        [100, 14, 5],
        [106, 12, 5],
        [112, 10, 6]
      ];
      ctx.fillStyle = '#c9412e';
      ctx.fillRect(pgX, 81, 2, 36);
      tiers.forEach(([ty, tw, th]) => {
        ctx.fillStyle = '#231f20';
        ctx.fillRect(pgX - Math.floor(tw / 2), ty, tw, 1);
        ctx.fillStyle = '#b93829';
        ctx.fillRect(pgX - Math.floor((tw - 4) / 2), ty + 1, tw - 4, th);
        ctx.fillStyle = '#f4ede2';
        ctx.fillRect(pgX - Math.floor((tw - 6) / 2), ty + 2, tw - 6, 1);
      });

      // Vermillion Torii gate standing in front-left of Shrine
      ctx.fillStyle = '#b93829';
      ctx.fillRect(24, 103, 3, 20);
      ctx.fillRect(42, 103, 3, 20);
      ctx.fillStyle = '#231f20';
      ctx.fillRect(19, 100, 31, 2);
      ctx.fillStyle = '#c9412e';
      ctx.fillRect(20, 102, 29, 2);
      ctx.fillRect(23, 107, 23, 2);
      ctx.fillRect(33, 103, 3, 5);
      ctx.fillStyle = '#231f20';
      ctx.fillRect(23, 120, 5, 3);
      ctx.fillRect(41, 120, 5, 3);

      // 9. Foreground Rich Mossy Meadow + Sunlit Grass Blades & Winding Dirt Footpath
      ctx.fillStyle = hillFrontCol;
      for (let x = 0; x < pxW; x++) {
        const h = 125 + Math.floor(Math.cos(x * 0.021) * 5);
        ctx.fillRect(x, h, 1, pxH - h);
      }

      // Winding warm footpath curving down from under the Torii gate
      for (let py = 121; py < pxH; py++) {
        const { pathX, pathHalf } = getWalkpathAt(py, pxH);
        ctx.fillStyle = pathEdgeCol;
        ctx.fillRect(pathX - pathHalf - 1, py, pathHalf * 2 + 2, 1);
        ctx.fillStyle = pathCol;
        ctx.fillRect(pathX - pathHalf + 1, py, pathHalf * 2 - 2, 1);
      }

      // Rich layered meadow grass tufts, wildflowers & fallen sakura petals
      for (let gy = 127; gy < pxH; gy += 3) {
        for (let gx = (gy * 7) % 9; gx < pxW; gx += 7) {
          const n = (gx * 19 + gy * 31) % 11;
          ctx.fillStyle = n < 4 ? grassLitCol : n < 8 ? hillBackCol : grassDeepCol;
          ctx.fillRect(gx, gy, 2, 1);
          if (n === 2) ctx.fillRect(gx + 1, gy - 1, 1, 1);
          if ((gx + gy * 3) % 23 === 0) {
            ctx.fillStyle = (gx % 2 === 0) ? petalCol : '#fff5b8';
            ctx.fillRect(gx, gy - 1, 1, 1);
          }
        }
      }

      // Dynamic Directional Shadows from Sun & Moon across terrain & walkpath
      drawCastShadow(ctx, 18, 121, 32, 20, lightX, lightY, shadowStrength * 0.8); // Left blossom tree
      drawCastShadow(ctx, 25, 122, 20, 4, lightX, lightY, shadowStrength);       // Torii left pillar
      drawCastShadow(ctx, 43, 122, 20, 4, lightX, lightY, shadowStrength);       // Torii right pillar
      drawCastShadow(ctx, 69, 120, 22, 28, lightX, lightY, shadowStrength * 0.85); // Shinto Shrine
      drawCastShadow(ctx, 104, 118, 28, 14, lightX, lightY, shadowStrength * 0.85); // 5-Tier Pagoda

      // 10. Redesigned Promenade Street Lamps shifted cleanly to the side of the walkpath
      const lamp1Path = getWalkpathAt(144, pxH);
      const lamp2Path = getWalkpathAt(161, pxH);
      const lamps = [
        { x: lamp1Path.pathX + lamp1Path.pathHalf + 5, y: 144, scale: 0.72 },
        { x: lamp2Path.pathX + lamp2Path.pathHalf + 6, y: 161, scale: 0.96 }
      ];
      lamps.forEach((lp) => {
        drawCastShadow(ctx, lp.x, lp.y, Math.round(22 * lp.scale), Math.round(6 * lp.scale), lightX, lightY, shadowStrength);
        drawStreetLamp(ctx, lp.x, lp.y, lp.scale, lanternOpacity, lightX, rimColor);
      });

      // Tiny pixel red ladybug on foreground grass (x=190, y=156)
      ctx.fillStyle = '#d93628';
      ctx.fillRect(190, 155, 3, 2);
      ctx.fillStyle = '#1b1a1d';
      ctx.fillRect(191, 155, 1, 1);
      ctx.fillRect(189, 156, 1, 1);

      // 11. Hero Right-Side High-Detail Plum Blossom Tree + Directional Canopy Shadow
      drawCastShadow(ctx, 336, 138, 44, 52, lightX, lightY, shadowStrength * 0.9);
      drawPlumBlossomTree(ctx, 336, 138, treePalette, tick, 1);

      // 12. Drifting Sakura Petals across the scene
      ctx.fillStyle = petalCol;
      petals.forEach((pt) => {
        pt.x += pt.vx;
        pt.y += pt.vy;
        if (pt.x < 0) pt.x = pxW - 1;
        if (pt.y > pxH) {
          pt.y = 0;
          pt.x = (pt.x + 79) % pxW;
        }
        ctx.fillRect(Math.floor(pt.x), Math.floor(pt.y), pt.size, pt.size);
      });
    }

    let rafId = null;
    let tick = 0;

    function loop(now) {
      tick++;
      drawPixelScene(tick, now || performance.now());
      rafId = window.requestAnimationFrame(loop);
    }

    rafId = window.requestAnimationFrame(loop);

    return {
      setMode(mode) {
        if (!SKY_PALETTES[mode] || mode === targetMode) return;
        fromMode = targetMode;
        targetMode = mode;
        animStart = performance.now();
      },
      destroy() {
        if (rafId) window.cancelAnimationFrame(rafId);
      }
    };
  }

  function runEnsoPreloader() {
    const loader = document.getElementById('ensoLoader');
    if (!loader) return;
    const pctEl = document.getElementById('ensoPct');
    let pct = 50;
    const finish = () => loader.classList.add('done');
    loader.addEventListener('click', finish, { once: true });
    const timer = window.setInterval(() => {
      pct = Math.min(100, pct + 50);
      if (pctEl) pctEl.textContent = pct + '%';
      if (pct >= 100) {
        window.clearInterval(timer);
        window.setTimeout(finish, 80);
      }
    }, 80);
  }

  generateWashiTile();
  window.AgenticScene = {
    initPixelHorizon,
    runEnsoPreloader
  };
})();
