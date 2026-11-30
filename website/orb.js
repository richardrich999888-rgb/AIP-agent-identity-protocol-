/* VANIAN — procedural particle field. All positions and paths are generated locally. */
(() => {
  'use strict';

  const TAU = Math.PI * 2;
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  let motion = !reduced.matches;
  const scenes = [];
  const clamp = (v, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v));

  function randomGenerator(seed) {
    return () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed / 4294967296;
    };
  }

  // Map a smooth sheet of signals onto a warped spherical shell.
  function shell(longitude, latitude, scale = 1) {
    const c = Math.cos(latitude);
    const p = latitude + c * (
      0.25 * Math.sin(longitude * 2 + latitude * 2.3) +
      0.13 * Math.sin(longitude * 3 - latitude * 3.4 + 0.8) +
      0.052 * Math.sin(longitude * 5 + latitude * 5.2)
    );
    const t = longitude + 0.22 * Math.sin(latitude * 4 + longitude) +
      0.09 * Math.sin(latitude * 6 - longitude * 2);
    const r = scale * (1 + c * c * (0.033 * Math.sin(2 * t - p * 2.3) +
      0.017 * Math.cos(t * 4 + p * 4)));
    return [r * Math.cos(p) * Math.cos(t), r * Math.sin(p), r * Math.cos(p) * Math.sin(t)];
  }

  const palette = [
    [155, 105, 253], [186, 139, 255], [217, 182, 255], [249, 225, 255],
    [123, 54, 218], [153, 75, 226], [192, 106, 236], [251, 226, 255]
  ];
  const tints = palette.map(rgb => Array.from({length: 15}, (_, i) =>
    'rgba(' + rgb.join(',') + ',' + ((i + 1) / 15).toFixed(3) + ')'));

  function lightSprite(rgb) {
    const stamp = document.createElement('canvas');
    stamp.width = stamp.height = 48;
    const ctx = stamp.getContext('2d');
    const gradient = ctx.createRadialGradient(24, 24, 0, 24, 24, 24);
    gradient.addColorStop(0, 'rgba(247,247,255,1)');
    gradient.addColorStop(0.055, 'rgba(' + rgb.join(',') + ',1)');
    gradient.addColorStop(0.18, 'rgba(' + rgb.join(',') + ',0.48)');
    gradient.addColorStop(0.48, 'rgba(' + rgb.join(',') + ',0.105)');
    gradient.addColorStop(1, 'rgba(' + rgb.join(',') + ',0)');
    ctx.fillStyle = gradient;
    ctx.fillRect(0, 0, 48, 48);
    return stamp;
  }

  const spark = [lightSprite([161,85,255]), lightSprite([221,145,252])];

  function orbGeometry() {
    const random = randomGenerator(0x17bd98e);
    const vertices = [];
    const filaments = [];
    const links = [];
    const stars = [];
    const add = (p, power, size, tint) => vertices.push([...p, power, size, tint]);

    // Closely spaced trajectories fold and part in distinct luminous bands.
    const rows = 119;
    for (let row = 0; row < rows; row++) {
      const lat = ((row + 0.55) / rows - 0.5) * Math.PI;
      const points = Math.ceil(43 + 197 * Math.cos(lat));
      const phase = random() * 0.7;
      const weave = 0.56 + 0.44 * Math.sin(row * 0.51 + Math.sin(row * 0.092) * 1.7);
      for (let col = 0; col < points; col++) {
        const lon = ((col + phase + random() * 0.26) / points) * TAU;
        const p = shell(lon, lat + (random() - 0.5) * 0.005, 1 + (random() - 0.5) * 0.009);
        const flow = 0.5 + 0.5 * Math.sin(lon * 3.1 + lat * 5.3 + 2.1 * Math.sin(lon - lat));
        const notch = 0.46 + 0.54 * Math.pow(Math.abs(Math.cos(lon * 1.5 - lat * 1.45)), 0.6);
        if (random() < 0.055 + (1 - flow) * 0.12) continue;
        const power = (0.18 + 0.38 * weave + 0.38 * flow) * notch * (0.46 + 0.54 * random());
        add(p, power, 0.47 + random() * 0.67 + weave * 0.22, random());
      }

      // Only a few strands connect continuously. Their majority remains visibly granular.
      if (row % 7 === 1 || row % 13 === 0) {
        const start = random() * TAU;
        const length = 0.55 + random() * 2.75;
        const strip = [];
        for (let k = 0; k <= 72; k++) strip.push(shell(start + length * (k / 72), lat, 1.004));
        filaments.push(strip);
      }
    }

    // A second family of fine, tilted streams crosses the first, like local relationships.
    for (let stream = 0; stream < 22; stream++) {
      const origin = stream * TAU / 22;
      for (let step = 0; step < 125; step++) {
        const f = step / 124;
        const lat = -1.36 + f * 2.73;
        const lon = origin + lat * 0.7 + Math.sin(lat * 2.9 + origin * 2) * 0.22;
        add(shell(lon, lat, 1.008), 0.13 + random() * 0.32, 0.45 + random() * 0.64, random());
      }
    }

    // Translucent ribbons of tightly sampled signal travel, with softer parallel trails.
    const lanes = [
      [0.27,0.34,1.17,0.8], [-0.64,0.27,1.53,2.7], [0.73,0.28,1.25,3.5]
    ];
    for (const [height, swing, freq, shift] of lanes) {
      for (let lane = 0; lane < 6; lane++) {
        for (let i = 0; i < 257; i++) {
          const u = i / 257 * TAU;
          const lat = height + swing * Math.sin(u + shift) + 0.11 * Math.sin(u * 2 + freq) +
            (lane - 2.5) * (0.006 + 0.005 * (1 + Math.cos(u * 2.3)));
          const rhythm = 0.5 + 0.5 * Math.cos(u * 2.5 + shift);
          if (random() < 0.13 + (1 - rhythm) * 0.2) continue;
          add(shell(u, lat, 1.012), (0.25 + 0.55 * rhythm) * (0.4 + random() * 0.6),
            0.53 + random() * 0.68, random());
        }
      }
    }

    // Braided sheets trace correlated patterns over the observer-facing side of the shell.
    // Their widening and narrowing cross sections leave negative space between families.
    const currents = [
      {lanes:25, scale:1.022, phase:0.1, height:-0.02, gain:1.28, width:0.19},
      {lanes:13, scale:1.014, phase:1.66, height:-0.84, gain:1.08, width:0.16},
      {lanes:12, scale:1.018, phase:-2.16, height:0.65, gain:0.98, width:0.14}
    ];
    for (const current of currents) {
      for (let j=0;j<current.lanes;j++) {
        const spread=(j/(current.lanes-1)-0.5)*2;
        const rowShift=random();
        for (let k=0;k<223;k++) {
          const u=(k+rowShift+0.18*random())/223*TAU-Math.PI;
          const phase=current.phase;
          const width=current.width*(0.65+0.48*Math.sin(u*3+phase));
          const v=current.height + 0.54*Math.sin(2.04*u+phase) +
            0.26*Math.cos(3.53*u+phase*1.3) + spread*width +
            spread*spread*0.035*Math.cos(5*u+phase);
          const cu=Math.cos(u);
          const radius=current.scale+0.007*Math.sin(3*u+v)+0.005*spread;
          const p=[Math.sin(u)*radius,cu*Math.sin(v)*radius,cu*Math.cos(v)*radius];
          const patch=0.56+0.44*Math.cos(u*3.37+spread*0.7+phase);
          const thread=0.61+0.39*Math.cos(j*1.33+phase);
          if (random()<0.15+0.25*(1-patch)) continue;
          add(p,(0.33+0.52*patch)*thread*(0.49+0.51*random())*current.gain,
            0.60+0.68*random()+0.16*patch,0.28+random()*0.70);
        }
      }
    }

    // Short arched bridges connect shell clusters. The endpoints also form the brightest nodes.
    for (let i = 0; i < 57; i++) {
      const a = random() * TAU;
      const b = (random() - 0.5) * 2.55;
      const delta = (random() > 0.5 ? 1 : -1) * (0.16 + random() * 0.48);
      const rise = (random() - 0.5) * 0.56;
      const arch = random() * 0.065 + 0.01;
      const path = [];
      for (let k = 0; k <= 26; k++) {
        const f = k / 26;
        path.push(shell(a + delta * f, b + rise * f, 1.015 + arch * Math.sin(f * Math.PI)));
      }
      links.push({path, phase:random(), active:i % 3 === 0});
    }

    for (let i = 0; i < 125; i++) {
      const a = random() * TAU;
      const r = 1.025 + Math.pow(random(), 1.45) * 0.69;
      stars.push({x:Math.cos(a)*r, y:Math.sin(a)*r, z:random(),
        size:0.35 + random()*0.95, alpha:0.12 + 0.50*random(), phase:random()*TAU});
    }

    // Group points by color and opacity during projection to minimize canvas state changes.
    const source = new Float32Array(vertices.length * 6);
    vertices.forEach((v, i) => source.set(v, i * 6));
    return {source, filaments, links, stars};
  }

  function tintIndex(x, y, z, tint) {
    const exposure = x * 0.70 + y * 0.75 + Math.sin(y * 5 + x * 2) * 0.10;
    if (exposure > 0.61) return tint > 0.72 ? 7 : (tint > 0.31 ? 6 : 5);
    if (exposure > 0.14) return tint > 0.65 ? 5 : (tint > 0.34 ? 4 : 2);
    return tint > 0.86 && z > 0.36 ? 3 : (tint > 0.49 ? 2 : (tint > 0.25 ? 1 : 0));
  }

  // Bake the translucent body once. The live particle sheets and paths form its surface.
  function pigmentSphere() {
    const stamp = document.createElement('canvas');
    const side = 480;
    stamp.width = stamp.height = side;
    const ctx = stamp.getContext('2d');
    const pixels = ctx.createImageData(side, side);
    const inks = [
      [0, 39, 12, 91], [.25, 77, 28, 160], [.49, 126, 62, 224],
      [.71, 172, 104, 237], [.86, 219, 162, 246], [1, 250, 229, 255]
    ];
    for (let j = 0; j < side; j++) {
      const y = (1 - (j + .5) / side * 2) * 1.07;
      for (let i = 0; i < side; i++) {
        const x = ((i + .5) / side * 2 - 1) * 1.07;
        const radius = Math.hypot(x, y);
        const a = Math.atan2(y, x);
        const edge = 1 + .009 * Math.cos(3*a - .6) + .008 * Math.sin(5*a + .3);
        const d = radius / edge;
        if (d >= 1.045) continue;
        const z = Math.sqrt(Math.max(0, 1 - d*d));
        const key = clamp(.51*x + .64*y + .57*z);
        const rim = Math.pow(1-z, 2.4);
        const curl = Math.sin(y*6 + x*1.9 + Math.sin(x*3-z)*2.2);
        const folds = .05*curl + .046*Math.cos(x*3.6 - y*5.4 + z*3 + curl*.8);
        const pigment = clamp(.175 + key*.66 + rim*.19 + folds +
          .072*Math.exp(-9*((x-.42)**2 + (y-.47)**2)));
        let k = 1;
        while (k < inks.length - 1 && inks[k][0] < pigment) k++;
        const low = inks[k-1], high = inks[k];
        const t = (pigment - low[0])/(high[0] - low[0]);
        const index = (j * side + i)*4;
        for (let c = 1; c <= 3; c++) pixels.data[index+c-1] = low[c] + (high[c]-low[c])*t;
        const feather = clamp((1.045-d)/.12);
        const opacity = (.92 - .12*key) * feather*feather*(3-2*feather);
        pixels.data[index+3] = 255*opacity;
      }
    }
    ctx.putImageData(pixels, 0, 0);
    return stamp;
  }

  function createOrb(ctx) {
    const {source, filaments, links, stars} = orbGeometry();
    const buckets = Array.from({length:120}, () => []);
    const angle = 0.255, tiltC = Math.cos(angle), tiltS = Math.sin(angle);
    let glow, orbitInk, glowKey;
    const body = pigmentSphere();
    // The inlet points follow cubic trajectories from the surrounding field to the shell.
    const inlets=[
      [[1.43,-0.73],[1.11,-0.95],[0.93,-0.56],[0.74,-0.53]],
      [[-1.48,0.53],[-1.31,0.47],[-1.13,0.36],[-0.90,0.28]],
      [[1.39,0.58],[1.12,0.53],[1.04,0.44],[0.92,0.34]]
    ];

    return (w, h, time) => {
      ctx.clearRect(0, 0, w, h);
      const r = Math.min(w * 0.367, h * 0.413);
      if (!r) return;
      const cx = w * 0.50, cy = h * 0.49;
      const scale = clamp(r / 220, 0.55, 1.32);
      const rot = -0.13 + time * 0.018, cos = Math.cos(rot), sin = Math.sin(rot);
      const project = ([x, y, z]) => {
        const nx = x * cos + z * sin;
        const nz = z * cos - x * sin;
        return [cx + (nx * tiltC - y * tiltS) * r, cy - (y * tiltC + nx * tiltS) * r, nz];
      };
      const gradientKey = w + '/' + h;
      if (gradientKey !== glowKey) {
        glowKey = gradientKey;
        orbitInk = ctx.createLinearGradient(cx-r,cy+r*.4,cx+r,cy-r*.4);
        orbitInk.addColorStop(0,'#5921d5');
        orbitInk.addColorStop(.50,'#a466ef');
        orbitInk.addColorStop(1,'#ce91f1');
        glow = ctx.createRadialGradient(cx + r*0.04,cy-r*0.06,r*0.09,cx,cy,r*1.31);
        glow.addColorStop(0,'rgba(182,124,245,0.11)');
        glow.addColorStop(0.65,'rgba(178,105,235,0.14)');
        glow.addColorStop(0.83,'rgba(168,94,235,0.09)');
        glow.addColorStop(1,'rgba(176,108,230,0)');
      }
      ctx.fillStyle = glow;
      ctx.fillRect(0,0,w,h);

      ctx.save();
      ctx.globalCompositeOperation = 'source-over';
      for (const s of stars) {
        const f = time * 0.019 + s.phase;
        ctx.globalAlpha = s.alpha * (0.77 + 0.23 * Math.cos(f));
        ctx.fillStyle = s.z > 0.6 ? '#9f53dc' : '#703dd2';
        const x = cx + (s.x + Math.sin(f) * 0.018) * r;
        const y = cy + (s.y + Math.cos(f) * 0.014) * r;
        ctx.fillRect(x,y,s.size*scale,s.size*scale);
      }
      for (let j=0;j<inlets.length;j++) {
        const controls=inlets[j];
        const at=(u,k)=>{
          const v=1-u;
          return v*v*v*controls[0][k]+3*v*v*u*controls[1][k]+3*v*u*u*controls[2][k]+u*u*u*controls[3][k];
        };
        for (let n=0;n<6;n++) {
          const u=(time*0.045+j*0.27+n*0.1667)%1;
          const x=cx+at(u,0)*r,y=cy+at(u,1)*r;
          ctx.globalAlpha=0.62*Math.pow(Math.sin(u*Math.PI),0.9);
          ctx.strokeStyle=n%3===0 ? '#a963e2' : '#7740ce';
          ctx.lineWidth=scale*(n%3===0 ? 0.78 : 0.43);
          ctx.beginPath();
          const tail=Math.max(0,u-0.024);
          ctx.moveTo(cx+at(tail,0)*r,cy+at(tail,1)*r);
          ctx.lineTo(x,y);ctx.stroke();
          if (n%3===0) {
            const s=5.3*scale;
            ctx.drawImage(spark[j%2],x-s/2,y-s/2,s,s);
          }
        }
      }
      ctx.globalAlpha = 1;

      // The tilted ellipse, tapered stroke and hollow satellite echo the brand emblem.
      const inclination = -.34, ci = Math.cos(inclination), si = Math.sin(inclination);
      function orbit(a) {
        const ox = Math.cos(a)*1.33, oy = Math.sin(a)*.24;
        return [cx+r*(ox*ci-oy*si), cy+r*(.065+ox*si+oy*ci), Math.sin(a)];
      }
      function drawOrbit(front) {
        const edge1 = [], edge2 = [];
        const start = front ? 0 : Math.PI;
        for (let j=0; j<=150; j++) {
          const a = start + Math.PI*j/150;
          const p = orbit(a), tangent = orbit(a+.001);
          const dx = tangent[0]-p[0], dy = tangent[1]-p[1];
          const length = Math.hypot(dx,dy);
          const half = (.31 + (front ? 1.34 : .72) *
            Math.pow(.5+.5*Math.cos(a+2.50),1.4)) * scale;
          edge1.push([p[0]-dy/length*half,p[1]+dx/length*half]);
          edge2.push([p[0]+dy/length*half,p[1]-dx/length*half]);
        }
        ctx.beginPath();
        ctx.moveTo(...edge1[0]);
        for (const p of edge1) ctx.lineTo(...p);
        for (const p of edge2.reverse()) ctx.lineTo(...p);
        ctx.closePath();
        ctx.globalAlpha = front ? .95 : .58;
        ctx.fillStyle = orbitInk;
        ctx.fill();
        ctx.globalAlpha = 1;
      }
      drawOrbit(false);
      ctx.drawImage(body, cx-r*1.07,cy-r*1.07,r*2.14,r*2.14);

      function strokeCurve(points, alpha, width, purple = false) {
        // Back-facing segments glow more faintly through folded surface layers.
        for (let half=0;half<2;half++) {
          ctx.strokeStyle = (purple ? 'rgba(113,41,201,' : 'rgba(241,208,255,') +
            (alpha * (half ? 1 : 0.22)) + ')';
          ctx.lineWidth = width * scale;
          ctx.beginPath();
          let pen = false;
          for (const point of points) {
            const p = project(point);
            if ((p[2] >= 0) !== Boolean(half)) {pen=false;continue;}
            if (pen) ctx.lineTo(p[0],p[1]); else ctx.moveTo(p[0],p[1]);
            pen=true;
          }
          ctx.stroke();
        }
      }
      for (const line of filaments) strokeCurve(line, 0.27, 0.67);
      for (let i=0;i<links.length;i++) strokeCurve(links[i].path, 0.20 + (i%4)*0.037, 0.73, i%3 === 0);

      for (const bin of buckets) bin.length = 0;
      for (let i=0;i<source.length;i+=6) {
        const nx = source[i]*cos + source[i+2]*sin;
        const z = source[i+2]*cos - source[i]*sin;
        const y = source[i+1]*tiltC + nx*tiltS;
        const x = nx*tiltC - source[i+1]*tiltS;
        const tint = source[i+5];
        const light = clamp(x*0.40 + y*0.62 + z*0.56 + 0.14);
        const rim = 1 - Math.min(1,Math.abs(z));
        const lit = (0.79 + light * 1.05 + rim * rim * 0.43) * (z < -0.05 ? 0.23 + 0.12*rim : 1);
        const alpha = clamp(source[i+3]*lit*1.34,0,0.98);
        if (alpha < 0.032) continue;
        const bucket = tintIndex(x,y,z,tint) * 15 + Math.min(14,Math.floor(alpha*15));
        const size = source[i+4] * scale * (z < -0.05 ? 0.72 : 0.94+light*0.32);
        buckets[bucket].push(cx+x*r,cy-y*r,size);
      }
      for (let i=0;i<buckets.length;i++) {
        const bin=buckets[i];
        if (!bin.length) continue;
        ctx.fillStyle=tints[Math.floor(i/15)][i%15];
        for (let j=0;j<bin.length;j+=3) ctx.fillRect(bin[j],bin[j+1],bin[j+2],bin[j+2]);
      }

      for (const link of links) {
        const p = project(link.path[0]);
        if (p[2] > -0.09) {
          const s=(link.active ? 12 : 6.4) * scale;
          ctx.globalAlpha=link.active ? 0.92 : 0.65;
          ctx.drawImage(spark[Number(p[0]-cx > (p[1]-cy)*0.40)],p[0]-s/2,p[1]-s/2,s,s);
        }
        if (link.active) {
          const v = ((time * 0.061 + link.phase)%1) * (link.path.length-1);
          const idx = Math.floor(v), blend=v-idx;
          const a=project(link.path[idx]), b=project(link.path[Math.min(link.path.length-1,idx+1)]);
          if (a[2] > -0.1) {
            const s=(5.5 + 5.5* Math.sin(blend*Math.PI/2+0.08))*scale;
            ctx.globalAlpha=0.67;
            ctx.drawImage(spark[1],a[0]+(b[0]-a[0])*blend-s/2,a[1]+(b[1]-a[1])*blend-s/2,s,s);
          }
        }
      }
      ctx.globalAlpha=1;
      drawOrbit(true);
      const satellite = orbit(-.46+time*.021);
      if (satellite[2] >= 0 || Math.hypot(satellite[0]-cx,satellite[1]-cy) >= .99*r) {
        ctx.beginPath();
        ctx.arc(satellite[0],satellite[1],4.2*scale,0,TAU);
        ctx.fillStyle = '#faf3ff';
        ctx.fill();
        ctx.lineWidth = 1.7*scale;
        ctx.strokeStyle = '#9f5ddc';
        ctx.stroke();
      }
      ctx.restore();
    };
  }

  function createField(ctx) {
    const random=randomGenerator(0x142b3c);
    const traces=Array.from({length:48},(_,i)=>({
      ph: i / 47,
      v:0.42 + random()*0.32,
      xs:Array.from({length:116},(_,j)=>(j+random()*0.59)/116)
    }));
    return (w,h,t) => {
      ctx.clearRect(0,0,w,h);
      const scale = clamp(w/1100,0.68,1.35);
      ctx.save();
      ctx.globalCompositeOperation='lighter';
      for (const row of traces) {
        const ph=row.ph;
        ctx.fillStyle=ph>0.65 ? '#d595f6' : '#9f69f8';
        for (let i=0;i<row.xs.length;i++) {
          const u=row.xs[i];
          const wave = Math.sin(u*6.8+ph*2.35+t*0.055);
          const bend = Math.sin(u*11.5-ph*2.13+t*0.031);
          const y = (0.55 + (ph-0.5)*0.44 + wave*0.22 + bend*0.064) * h;
          const edge = Math.pow(Math.abs(u-0.5)*2,1.25);
          ctx.globalAlpha=(0.12 + 0.68*edge)*(0.30+row.v*0.65)*(0.68+wave*0.26);
          const s=scale*(0.53+row.v*0.81+edge*0.24);
          ctx.fillRect(w*u,y,s,s);
        }
      }
      ctx.restore();
    };
  }

  function mount(id, factory) {
    const canvas=document.getElementById(id);
    if (!canvas) return;
    const ctx=canvas.getContext('2d',{alpha:true});
    if (!ctx) return;
    const draw=factory(ctx);
    let w=0,h=0,visible=true,raf=0,elapsed=0,previous=0;

    function frame(now) {
      raf=0;
      if (!motion || !visible || document.hidden) { previous=0;return; }
      const dt=previous ? now-previous : 1000/24;
      if (dt >= 1000/24-2) {
        elapsed += Math.min(dt,95)/1000;
        draw(w,h,elapsed);
        previous=now;
      }
      raf=requestAnimationFrame(frame);
    }
    function synchronize() {
      if (raf) cancelAnimationFrame(raf);
      raf=0;previous=0;
      if (motion && visible && !document.hidden) raf=requestAnimationFrame(frame);
    }
    function size() {
      const rect=canvas.getBoundingClientRect();
      w=rect.width;h=rect.height;
      if (!w || !h) return;
      const ratio=Math.min(window.devicePixelRatio || 1,w < 600 ? 2 : 1.65);
      canvas.width=Math.round(w*ratio); canvas.height=Math.round(h*ratio);
      ctx.setTransform(ratio,0,0,ratio,0,0);
      draw(w,h,elapsed);
      synchronize();
    }
    new ResizeObserver(size).observe(canvas);
    new IntersectionObserver(entries => {
      visible=entries[0].isIntersecting;
      synchronize();
    },{rootMargin:'48px'}).observe(canvas);
    scenes.push(synchronize);
    size();
  }

  function boot() {
    mount('sphere',createOrb);
    mount('field',createField);
    const sync=()=>scenes.forEach(update => update());
    window.addEventListener('vanian:motion', e => {motion=Boolean(e.detail);sync();});
    reduced.addEventListener('change', e => {motion=!e.matches;sync();});
    document.addEventListener('visibilitychange',sync);
  }
  if (document.readyState==='loading') document.addEventListener('DOMContentLoaded',boot,{once:true});
  else boot();
})();
