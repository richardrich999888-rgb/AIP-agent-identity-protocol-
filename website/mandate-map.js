// Interactive relationships in the illustrative supplier-payment mandate.
(() => {
  'use strict';
  const select = selector => document.querySelector(selector);
  const nodes = [
    {id:'operator', name:'Manager', role:'Finance manager', x:89,y:105, shape:'diamond', description:'The manager grants permission to draft one supplier payment. Release requires a separate approval.'},
    {id:'grant', name:'Mandate', role:'Delegated permission', x:253,y:60, shape:'hex', description:'The mandate names the supplier, sets a ₹25,000 limit and permits preparation only.'},
    {id:'agent', name:'Payments agent', role:'Parent agent', x:265,y:177, shape:'circle', description:'The payments agent may draft a ₹25,000 instruction for the approved supplier. Only the finance manager can authorize release.'},
    {id:'child', name:'Delegated agent', role:'Task delegation', x:398,y:198, shape:'circle', description:'The delegated agent requests release. That exceeds its draft-only mandate. The request needs review and there is no evidence of settlement.'},
    {id:'tool', name:'Payment tool', role:'Finance tool', x:452,y:99, shape:'square', description:'The tool records a draft and a release request. A request alone does not establish that money moved.'},
    {id:'record', name:'Instruction', role:'Payment record', x:532,y:247, shape:'hex', description:'The instruction identifies the supplier and amount. Settlement remains unconfirmed until a provider confirmation can be matched.'},
    {id:'process', name:'Worker', role:'Process', x:323,y:289, shape:'square', description:'The worker handled the request. A process event shows execution but cannot establish settlement.'},
    {id:'observer', name:'Observer', role:'Execution observer', x:100,y:250, shape:'diamond', description:'The observer records supported process activity so reviewers can compare it with the signed mandate.'}
  ];
  const edges = [
    ['operator','grant','observed',-16],['grant','agent','observed',18],
    ['agent','tool','observed',-25],['agent','child','observed',12],
    ['child','tool','unusual',-14],['tool','record','observed',-15],
    ['child','process','observed',-18],['process','record','gap',17],
    ['observer','process','observed',25]
  ];
  const colors = {observed:'#b3bed9',unusual:'#ffba58',gap:'#b6bbc7'};
  const svg = select('#relationship-map');
  const ns = 'http://www.w3.org/2000/svg';
  function element(tag, attributes, parent) {
    const el = document.createElementNS(ns,tag);
    Object.entries(attributes).forEach(([key,value]) => el.setAttribute(key,String(value)));
    parent.append(el);
    return el;
  }
  const haze = element('defs',{},svg);
  const halo = element('radialGradient',{id:'agent-halo'},haze);
  element('stop',{offset:'0%','stop-color':'#b190f0','stop-opacity':'.27'},halo);
  element('stop',{offset:'100%','stop-color':'#8b5cf6','stop-opacity':'0'},halo);
  element('ellipse',{cx:265,cy:177,rx:120,ry:104,fill:'url(#agent-halo)'},svg);

  // A faint, unlabelled neighborhood gives the selected entities spatial context.
  for (const [cx,cy,r,count] of [[155,160,68,21],[390,188,75,26],[252,210,125,24]]) {
    const dots = Array.from({length:count}, (_, i) => {
      const angle = i * 2.39996, radius = r * Math.sqrt((i + .5)/count);
      return [cx + Math.cos(angle)*radius*1.3, cy + Math.sin(angle)*radius*.77];
    });
    dots.forEach(([x,y],i) => {
      if (i > 2) element('line',{x1:x,y1:y,x2:dots[i-3][0],y2:dots[i-3][1],stroke:'#827693','stroke-width':'.6',opacity:'.24'},svg);
      element('circle',{cx:x,cy:y,r:i % 5 === 0 ? 1.6 : 1, fill:'#9783a7',opacity:'.48'},svg);
    });
  }
  const paths = [];
  const widgets = [];
  const byId = new Map(nodes.map(n => [n.id,n]));
  edges.forEach(([from,to,type,bend], index) => {
    const a=byId.get(from), b=byId.get(to);
    const dx=b.x-a.x, dy=b.y-a.y, len=Math.hypot(dx,dy);
    const d='M '+a.x+' '+a.y+' Q '+((a.x+b.x)/2-dy/len*bend)+' '+((a.y+b.y)/2+dx/len*bend)+' '+b.x+' '+b.y;
    const edge=element('path',{d,fill:'none',stroke:colors[type],'stroke-width':type==='unusual'?1.8:1,'stroke-dasharray':type==='gap'?'3 5':'none'},svg);
    let bead;
    if (type !== 'gap') {
      bead = element('circle',{r:type==='unusual'?2.3:1.7,fill:colors[type],'aria-hidden':'true'},svg);
      element('animateMotion',{dur:(5 + index*.44)+'s',begin:('-'+index*1.4)+'s',repeatCount:'indefinite',path:d},bead);
    }
    paths.push({from,to,edge,bead});
  });
  const geometry = {diamond:['polygon',{points:'0,-12 12,0 0,12 -12,0'}],hex:['polygon',{points:'-7,-11 7,-11 13,0 7,11 -7,11 -13,0'}],square:['rect',{x:-10,y:-10,width:20,height:20,rx:2}],circle:['circle',{r:14}]};
  nodes.forEach((node,idx) => {
    const group=element('g',{class:'map-node',role:'button',tabindex:'0','aria-label':node.name+', '+node.role,'aria-pressed':'false',transform:'translate('+node.x+' '+node.y+')'},svg);
    element('circle',{r:36,fill:'transparent'},group);
    element('circle',{r:22,class:'halo'},group);
    const [tag,coords]=geometry[node.shape];
    element(tag,{...coords,class:'body',fill:node.id==='agent'?'#423758':'#272b38',stroke:node.id==='agent'?'#d1b9ff':'#9d94b9','stroke-width':1.15},group);
    element('circle',{r:node.id==='agent'?4:2,fill:node.id==='agent'?'#d6bfff':'#d3acdf'},group);
    const text=element('text',{y:33,'text-anchor':'middle'},group);
    text.textContent=node.name;
    const activate=() => updateNode(node.id);
    group.addEventListener('click',activate);
    group.addEventListener('focus',activate);
    group.addEventListener('pointerenter',event=>{if (event.pointerType==='mouse') activate();});
    group.addEventListener('keydown', event => {
      if (event.key==='Enter'||event.key===' ') {event.preventDefault();activate();}
      if (['ArrowRight','ArrowDown','ArrowLeft','ArrowUp'].includes(event.key)) {
        event.preventDefault();
        const offset=['ArrowRight','ArrowDown'].includes(event.key)?1:-1;
        widgets[(idx+offset+widgets.length)%widgets.length].group.focus();
      }
    });
    widgets.push({id:node.id,group});
  });
  let current = '';
  function updateNode(id) {
    if (id===current) return;
    current=id;
    const node=byId.get(id);
    select('#node-role').textContent=node.role;
    select('#node-name').textContent=node.name;
    select('#node-description').textContent=node.description;
    const connections=select('#node-connections');
    connections.replaceChildren();
    for (const item of paths) {
      const active=item.from===id || item.to===id;
      item.edge.setAttribute('opacity',active?'.93':'.24');
      if (item.bead) item.bead.setAttribute('opacity',active?'.96':'.15');
      if (active) {
        const other=byId.get(item.from===id?item.to:item.from);
        const button=document.createElement('button');
        button.type='button';button.textContent=other.name;
        button.addEventListener('click',()=>widgets.find(w=>w.id===other.id).group.focus());
        connections.append(button);
      }
    }
    for (const w of widgets) {
      w.group.setAttribute('aria-pressed',String(w.id===id));
      w.group.classList.toggle('selected',w.id===id);
    }
  }
  updateNode('agent');
  const dialog = select('#identity-detail-dialog');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  const motion = select('#map-motion');
  let playing = !reduce.matches;
  function syncMotion() {
    if (dialog.open && playing) svg.unpauseAnimations?.();
    else svg.pauseAnimations?.();
    motion.textContent = playing ? 'Pause motion' : 'Play motion';
  }
  motion.addEventListener('click', () => { playing = !playing; syncMotion(); });
  reduce.addEventListener('change', () => { playing = !reduce.matches; syncMotion(); });
  new MutationObserver(syncMotion).observe(dialog, {attributes:true, attributeFilter:['open']});
  syncMotion();
})();
