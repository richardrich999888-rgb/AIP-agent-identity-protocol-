(() => {
  "use strict";

  const TAU = Math.PI * 2;
  const violet = [168, 109, 255];
  const amethyst = [135, 70, 243];
  const orchid = [213, 149, 246];
  const pearl = [249, 223, 255];
  const lilac = [217, 188, 255];
  const mix = (a, b, t) => a.map((value, i) => Math.round(value + (b[i] - value) * t));
  const color = (rgb, alpha) => 'rgba(' + rgb.join(',') + ',' + Math.min(1, Math.max(0, alpha)).toFixed(3) + ')';
  const smooth = (a, b, x) => {
    const t = Math.max(0, Math.min(1, (x - a) / (b - a)));
    return t * t * (3 - 2 * t);
  };
  const gauss = (x, center, spread) => Math.exp(-Math.pow((x - center) / spread, 2));
  function seeded(seed) {
    return () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed / 4294967296;
    };
  }
  function path(ctx, points, rgb, alpha = .6, width = 1) {
    if (!points.length || alpha <= 0) return;
    ctx.beginPath();
    ctx.moveTo(points[0][0], points[0][1]);
    for (let i = 1; i < points.length; i++) ctx.lineTo(points[i][0], points[i][1]);
    ctx.strokeStyle = color(rgb, alpha);
    ctx.lineWidth = width;
    ctx.stroke();
  }
  function point(ctx, x, y, radius, rgb, alpha = 1) {
    if (radius <= 0 || alpha <= 0) return;
    ctx.beginPath();
    ctx.arc(x, y, radius, 0, TAU);
    ctx.fillStyle = color(rgb, alpha);
    ctx.fill();
  }
  function halo(ctx, x, y, radius, rgb, alpha) {
    if (radius <= 0) return;
    const grad = ctx.createRadialGradient(x, y, 0, x, y, radius);
    grad.addColorStop(0, color(rgb, alpha));
    grad.addColorStop(.24, color(rgb, alpha * .43));
    grad.addColorStop(.6, color(rgb, alpha * .12));
    grad.addColorStop(1, color(rgb, 0));
    ctx.fillStyle = grad;
    ctx.fillRect(x-radius, y-radius, radius*2, radius*2);
  }
  function ring(ctx, x, y, size, rgb, alpha, width = .8) {
    ctx.beginPath();
    ctx.arc(x, y, size, 0, TAU);
    ctx.strokeStyle = color(rgb, alpha);
    ctx.lineWidth = width;
    ctx.stroke();
  }
  function sample(fn, count, from = 0, to = 1) {
    const points = [];
    for (let i = 0; i <= count; i++) points.push(fn(from + (to-from) * i/count));
    return points;
  }
  function dust(seed, count) {
    const random = seeded(seed);
    return Array.from({length:count}, () => ({
      x:random(), y:random(), z:random(), k:random(), a:random()*TAU
    }));
  }
  // Nearest-neighbor filaments use fixed seeds so the same relations remain legible in motion.
  function cluster(seed, count, lobes) {
    const random = seeded(seed);
    const nodes = Array.from({length:count}, (_, i) => {
      const lobe = lobes[i % lobes.length];
      const angle = random()*TAU;
      const radius = Math.sqrt(random());
      return {
        x:lobe[0] + Math.cos(angle)*radius*lobe[2],
        y:lobe[1] + Math.sin(angle)*radius*lobe[3],
        weight:random(), phase:random()*TAU
      };
    });
    const links = [];
    const seen = new Set();
    nodes.forEach((n, i) => {
      const distances = nodes.map((o,j) => [j, Math.hypot(o.x-n.x,(o.y-n.y)*.64)])
        .filter(([j]) => j!==i).sort((a,b) => a[1]-b[1]);
      for (const [j] of distances.slice(0, i % 7 === 0 ? 5 : 3)) {
        const key = Math.min(i,j)*count+Math.max(i,j);
        if (!seen.has(key)) { seen.add(key); links.push([i,j]); }
      }
    });
    return {nodes,links};
  }
  function network(ctx, graph, x, y, width, height, t, rgb, scale = 1) {
    const coords = graph.nodes.map(n=>[
      x + (n.x + .008*Math.sin(n.phase+t*.17))*width,
      y + (n.y + .013*Math.cos(n.phase+t*.15))*height
    ]);
    graph.links.forEach(([a,b],i) => {
      const alpha = .21 + .27*(.5+.5*Math.cos(i*.47+t*.23))**4;
      path(ctx,[coords[a],coords[b]],i%5===0?pearl:rgb,alpha,.62*scale);
    });
    graph.nodes.forEach((n,i) => {
      const [cx,cy] = coords[i];
      if (n.weight > .94) halo(ctx,cx,cy,8*scale,rgb,.3);
      point(ctx,cx,cy,(.65+n.weight**3*1.65)*scale,n.weight>.81?pearl:rgb,.58+.4*n.weight);
    });
    return coords;
  }

  const rawDust = dust(401,285);
  const transferGraph = cluster(52,82,[[.23,.35,.20,.27],[.61,.67,.25,.25],[.80,.23,.17,.18]]);
  function transformation(ctx,w,h,t,progress) {
    const left = .015*w, end = .73*w;
    const strand = (s,j) => {
      const f = j/20, phase = j*.47;
      const x = left+(end-left)*s;
      const merge = smooth(.06,.72,s + (progress-.5)*.11);
      const disarray = (1-merge)*.11*Math.sin(phase*2.1 + s*10 + t*.09);
      const organized = .06*Math.sin(s*12 - j*.13 + t*.15) +
        .11*Math.sin(s*7 + phase*.2);
      const spread = .41 - .26*merge + .24*smooth(.76,1,s);
      return [x,h*(.51 + (f-.5)*spread*1.55 + disarray + organized*merge)];
    };
    rawDust.forEach((p,i) => {
      const s = p.x**1.44 * .88;
      const j = i % 21;
      const [cx,cy] = strand(s,j);
      const scatter = (1-smooth(.05,.8,s))**2;
      const x = cx + (p.z-.5)*w*.018*scatter;
      const y = cy + (p.y-.5)*h*.53*scatter + Math.sin(t*.13+p.a)*h*.008;
      const pigment = p.z>.83?pearl:mix(violet,orchid,s*.7);
      if (i%11===0 && s<.47) path(ctx,[[x-2,y+1],[x+3+p.k*3,y-1]],pigment,.48,.7);
      else point(ctx,x,y,.45 + 1.02*p.k,pigment,.3+.6*p.z);
    });
    for (let j=0;j<=20;j++) {
      const start = .17 + .18*(.5+.5*Math.cos(j*2.72)) - progress*.06;
      const rgb = mix(violet,orchid,j/24);
      path(ctx,sample(s=>strand(s,j),72,start,1),rgb,.19+.18*(j%5===0),j%5===0?1:.6);
      const bead = start + ((t*.023+j*.147)%1)*(1-start);
      const [x,y] = strand(bead,j);
      point(ctx,x,y,j%5===0?1.7:1.05,j%3===0?pearl:lilac,.87);
    }
    const nodes = network(ctx,transferGraph,w*.72,h*.07,w*.265,h*.84,t,orchid);
    for (let k=0;k<7;k++) {
      const [x,y] = strand(1,3*k);
      const [nx,ny] = nodes[[0,12,24,33,45,51,66][k]];
      ctx.beginPath(); ctx.moveTo(x,y);
      ctx.bezierCurveTo(x+w*.035,y,nx-w*.03,ny,nx,ny);
      ctx.strokeStyle=color(k%3===0?pearl:orchid,.24);ctx.lineWidth=.7;ctx.stroke();
    }
  }

  const discovery = cluster(33,31,[[.44,.44,.35,.36],[.72,.67,.17,.2]]);
  const relations = cluster(139,52,[[.28,.57,.22,.26],[.70,.34,.16,.24],[.65,.82,.17,.10]]);
  function engine(ctx, realW, realH, t) {
    // A portrait box turns the single path vertically without changing its stage sequence.
    const vertical = realH>realW*1.3;
    let w=realW,h=realH;
    ctx.save();
    if(vertical) {
      w=realH;h=realW;
      ctx.translate(realW,0);
      ctx.rotate(Math.PI/2);
    }
    const unit=w/5;
    const baseline=.52*h;
    const compact = unit<90;
    const ribbon = (s,j) => {
      const xx=s*w;
      const pulse=gauss(s,.284,.078);
      const joint=gauss(s,.506,.082);
      const spread=gauss(s,.885,.071);
      const displacement= h*(.014*Math.sin(s*29+j*.6+t*.12) +
        pulse*(.14+.042*Math.cos(j*.4))*Math.sin(s*88 + j*.31-t*.22) +
        joint*.17*Math.sin((s-.41)*35+j*.42+t*.16) +
        spread*.07*Math.sin(j*.54));
      return [xx,baseline + h*(j-5)*.009 + displacement];
    };
    for(let j=0;j<11;j++) {
      path(ctx,sample(s=>ribbon(s,j),Math.min(230,Math.max(100,w/5)),.065,.905),
        mix(violet,pearl,j/14),.24+.14*(j%4===0),j%4===0?.93:.62);
      const s=.075+((j*.121+t*.018)%1)*.81;
      const [cx,cy]=ribbon(s,j);
      point(ctx,cx,cy,1.15,j%3===0?pearl:lilac,.72);
    }
    network(ctx,discovery,unit*.09,h*.12,unit*.86,h*.76,t,violet,compact?.75:.93);
    network(ctx,relations,unit*3.02,h*.08,unit*.96,h*.83,t+.9,orchid,compact?.78:.95);
    const fork=(s,j) => {
      const sign=j-3;
      const x=w*(.816+s*.16);
      const y=baseline+h*(.078*sign*Math.pow(s,1.15) +
        .05*Math.sin(s*4.2+sign*.45)*s + .045*Math.sin(s*8+sign*1.1)*s*(1-s));
      return [x,y];
    };
    for(let j=0;j<7;j++) {
      path(ctx,sample(s=>fork(s,j),27),j===4?pearl:mix(amethyst,orchid,j/6),j===4?.66:.42,j===4?1.25:.75);
      const s=((t*.042+j*.142)%1);
      const [cx,cy]=fork(s,j);
      point(ctx,cx,cy,1.3,j===4?pearl:orchid,.85);
      const [ex,ey]=fork(1,j);
      ring(ctx,ex,ey,1.85,orchid,.65);
    }
    ctx.restore();
  }

  const contourDust = dust(71,47);
  function behavior(ctx,w,h,t) {
    const cx=w*.5,cy=h*.52;
    const rx=Math.min(w*.366,h*.72),ry=Math.min(h*.34,w*.21);
    const shell = (a,r,i) => {
      const ripple=.105*Math.sin(3*a-.75+r*1.8+t*.06)+.062*Math.cos(5*a+2*r)+
        .038*Math.sin(8*a-1.4*r)+.063*Math.sin(2*a+r*3);
      const x=rx*r*(1+ripple)*Math.cos(a);
      const y=ry*r*(1-ripple*.6)*Math.sin(a);
      return [cx+x*.95+y*.55 + (1-r)*rx*.15, cy+y*.96-x*.27+ry*.13*Math.sin(2*a+i*.09)*r];
    };
    for(let i=0;i<30;i++){
      const r=.085+i*.038;
      const rgb=mix(violet,pearl,(.5+.5*Math.sin(i*.16))*.78);
      const start= .15+.27*Math.sin(i*.15+t*.064);
      const end=TAU+.18+.16*Math.sin(i*.17+t*.052);
      path(ctx,sample(a=>shell(a,r,i),100,start,end),rgb,.21+.42*Math.sin(i*.245+.6)**2,i%7===0?1.08:.72);
      if(i%4===0){
        const a=(1.3+i*.41+t*.075)%TAU;
        const [x,y]=shell(a,r,i);
        point(ctx,x,y,1.25,pearl,.79);
      }
    }
    contourDust.forEach((p,i)=>{
      const [x,y]=shell(p.a,1.09+p.x*.21,i);
      point(ctx,x,y,.42+p.y*.45,violet,.19+p.z*.3);
    });
  }

  const cloud = dust(888,880);
  function anomaly(ctx,w,h,t) {
    // A tilted density ridge with a distinct, spatially isolated observation.
    const X = (s,n) => w*(.115+s*.71 + n*.042);
    const Y = (s,n) => h*(.76 - .41*s + .088*Math.sin(5.5*s-.4) + n*.21*Math.sin(Math.PI*s)**.72);
    for(let i=0;i<15;i++){
      const level=(i-7)/8;
      path(ctx,sample(s=>[X(s,level),Y(s,level)+Math.sin(s*TAU*2+i*.9+t*.08)*1.2],65,.05,.99),
        mix(amethyst,orchid,i/18),.13+i%4*.029,.6);
    }
    cloud.forEach((p,i)=>{
      const s=(p.x+p.y)*.5;
      const n=(p.z+p.k-1)*1.6;
      const x=X(s,n)+(p.k-.5)*w*.043;
      const y=Y(s,n)+Math.sin(t*.13+p.a)*.85;
      const density=1-Math.min(1,Math.abs(n)*.7);
      point(ctx,x,y,.4+.76*p.k**2,mix(violet,orchid,s*.86),.27+.46*density);
    });
    const ox=w*.771,oy=h*.198;
    const shimmer=.5+.5*Math.sin(t*.55);
    const xx=X(.7,-.1), yy=Y(.7,-.1);
    ctx.setLineDash([1.5,4.4]);
    path(ctx,[[xx,yy],[ox,oy]],pearl,.35,.74);
    ctx.setLineDash([]);
    halo(ctx,ox,oy,14,pearl,.17+shimmer*.1);
    ring(ctx,ox,oy,7.2,pearl,.37);
    point(ctx,ox,oy,2.65,pearl,.94);
  }

  function forecast(ctx,w,h,t) {
    const split=.42;
    const fn=(s,branch,lane)=>{
      const p=Math.max(0,(s-split)/(1-split));
      const spread=p**1.22;
      const jitter=lane*(.017+.018*Math.sin(s*7+branch*.36))*(.45+spread);
      return [w*(.075+.85*s), h*(.63-.14*s + .085*Math.sin(s*8.1-.45) +
        .025*Math.sin(s*19+.8) + spread*(branch*.123 + .041*Math.sin(branch+s*5)) +
        jitter + .01*Math.sin(t*.108+lane+s*5)*s)];
    };
    for(let b=-3;b<=3;b++){
      for(let q=-2;q<=2;q++){
        const rgb = b===-2?pearl:mix(violet,orchid,(b+3)/7);
        const start = b===0?0:split-.025;
        const end = .94 + .047*Math.cos(b*2.21+q*.2);
        path(ctx,sample(s=>fn(s,b,q*.53),74,start,end),rgb,q===0?.59:.16,q===0?1:.64);
      }
      const [cx,cy]=fn(.94+.047*Math.cos(b*2.21),b,0);
      ring(ctx,cx,cy,b===-2?2.3:1.45,b===-2?pearl:orchid,.68,.7);
      const k= split+((b*.129+1+t*.024)%1)*(1-split);
      const [px,py]=fn(k,b,0);
      point(ctx,px,py,1.15,b===-2?pearl:lilac,.81);
    }
    for(const v of [.19,split]){
      const [x,y]=fn(v,0,0);
      ring(ctx,x,y,3.5,violet,.52);
      point(ctx,x,y,1.52,lilac,.91);
    }
  }

  function foundation(ctx,w,h,t) {
    const cx=w*.5,cy=h*.51;
    const r=Math.min(h*.32,w*.116);
    const limit=(cx-r)/w;
    for(let side=0;side<2;side++){
      const strand=(s,j)=>{
        const direction=side===0?1:-1;
        const x=side===0?w*(.012+limit*s):w*(.988-limit*s);
        const fade=1-smooth(.38,1,s);
        const phase=j*.45+s*10-t*.12;
        const y = cy+h*((.035+.16*fade)*Math.sin(phase) +
          (j-7)*(.007+.008*fade)+ .028*Math.sin(s*21+j*.13+t*.08)*fade*direction);
        return [x,y];
      };
      for(let j=0;j<15;j++){
        const rgb= side===0?mix(violet,lilac,j/24):mix(orchid,pearl,j/21);
        path(ctx,sample(s=>strand(s,j),80),rgb,.22+.28*(j%5===0),j%5===0?1:.62);
        const phase=(t*.033+j*.119)%1;
        const [xx,yy]=strand(phase,j);
        point(ctx,xx,yy,1.55,rgb,.87);
        if(side===0 && j%3===0){
          for(let k=1;k<6;k++){
            const x=k/7+.032*(j%2);
            path(ctx,[strand(x,j),strand(x+.025,j+2)],rgb,.22,.66);
          }
        }
      }
    }
    halo(ctx,cx,cy,r*1.7,violet,.12);
    const rows=[];
    const az=.203+t*.044;
    const levels=9,steps=13;
    for(let a=0;a<=levels;a++){
      const lat=Math.PI*(a/levels-.5);
      const row=[];
      for(let i=0;i<steps;i++){
        const lon=i/steps*TAU+az+(a%2)*.19;
        const xx=Math.cos(lat)*Math.sin(lon);
        const zz=Math.cos(lat)*Math.cos(lon);
        const yy=Math.sin(lat);
        row.push([cx+r*(xx*.96+.22*yy),cy+r*(-yy*.94+.27*zz+.14*xx),zz]);
      }
      rows.push(row);
    }
    rows.forEach((row,k)=>{
      row.forEach((p,i)=>{
        const front=(p[2]+1)*.5;
        const rgb=mix(violet,pearl,(i%4===0?.23:.12)+front*.56);
        const alpha=.13+.49*front**2;
        if(k>0 && k<levels) path(ctx,[p,row[(i+1)%steps]],rgb,alpha,.77);
        if(k<levels){
          path(ctx,[p,rows[k+1][i]],rgb,alpha,.76);
          path(ctx,[p,rows[k+1][(i+(k%2===0?steps-1:1))%steps]],rgb,alpha*.69,.6);
        }
        if(k>0&&k<levels)point(ctx,p[0],p[1],.65+.58*front,rgb,alpha+.16);
      });
    });
  }

  const drawings = {
    transformation,
    engine,
    'predictive-behavior':behavior,
    'predictive-anomaly':anomaly,
    'predictive-forecast':forecast,
    foundation
  };
  function init(){
    const figures = Object.entries(drawings).flatMap(([id,draw])=>{
      const canvas=document.getElementById(id);
      if(!canvas) return [];
      const ctx=canvas.getContext('2d',{alpha:true});
      return ctx ? [{canvas,ctx,draw,visible:false,w:0,h:0,progress:0,time:0,ratio:1}] : [];
    });
    if(!figures.length) return;
    const motionQuery=window.matchMedia('(prefers-reduced-motion: reduce)');
    let motion=!motionQuery.matches;
    let frame=0,last=0;
    const figureMap=new Map(figures.map(f=>[f.canvas,f]));
    function paint(f){
      if(!f.w||!f.h)return;
      f.ctx.setTransform(f.ratio,0,0,f.ratio,0,0);
      f.ctx.clearRect(0,0,f.w,f.h);
      f.draw(f.ctx,f.w,f.h,f.time,f.progress);
    }
    function tick(now){
      frame=0;
      if(document.hidden)return;
      if(now-last>=46){
        const delta=last?Math.min(.12,(now-last)/1000):0;
        last=now;
        for(const f of figures){
          if(f.visible){
            f.time+=delta;
            paint(f);
          }
        }
      }
      if(motion && figures.some(f=>f.visible)) frame=requestAnimationFrame(tick);
    }
    function schedule(){
      if(motion&&!document.hidden&&!frame&&figures.some(f=>f.visible)){
        last=0;
        frame=requestAnimationFrame(tick);
      }
    }
    function setMotion(state){
      motion=state;
      if(!motion){ cancelAnimationFrame(frame);frame=0; }
      else schedule();
    }
    function resize(f){
      const bounds=f.canvas.getBoundingClientRect();
      f.w=bounds.width;
      f.h=bounds.height;
      // Reconcile fractional CSS sizes and device-pixel density once per resize.
      f.ratio=Math.min(window.devicePixelRatio||1,2);
      const width=Math.max(1,Math.round(f.w*f.ratio));
      const height=Math.max(1,Math.round(f.h*f.ratio));
      if(f.canvas.width!==width)f.canvas.width=width;
      if(f.canvas.height!==height)f.canvas.height=height;
      paint(f);
    }
    const sizes=new ResizeObserver(entries=>entries.forEach(({target})=>resize(figureMap.get(target))));
    const visibility=new IntersectionObserver(entries=>{
      for(const entry of entries){
        const f=figureMap.get(entry.target);
        f.visible=entry.isIntersecting;
        if(f.visible)paint(f);
      }
      schedule();
    },{rootMargin:'50px'});
    figures.forEach(f=>{
      resize(f);
      sizes.observe(f.canvas);
      visibility.observe(f.canvas);
    });
    const flow=figures.find(f=>f.canvas.id==='transformation');
    let scrollPending=false;
    function updateProgress(){
      scrollPending=false;
      if(!flow || !flow.visible)return;
      const bounds=flow.canvas.getBoundingClientRect();
      flow.progress=1-Math.min(1,Math.max(0,(bounds.top + bounds.height)/(innerHeight + bounds.height)));
      if(!motion)paint(flow);
    }
    if(flow)window.addEventListener('scroll',()=>{
      if(!scrollPending && flow.visible){scrollPending=true;requestAnimationFrame(updateProgress);}
    },{passive:true});
    window.addEventListener('vanian:motion',event=>{
      if(typeof event.detail==='boolean')setMotion(event.detail);
    });
    motionQuery.addEventListener('change',event=>setMotion(!event.matches));
    document.addEventListener('visibilitychange',()=>{
      if(document.hidden){cancelAnimationFrame(frame);frame=0;}
      else schedule();
    });
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});
  else init();
})();
