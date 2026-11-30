(() => {
  'use strict';
  const select = (selector) => document.querySelector(selector);
  const menu = select('.menu-toggle');
  const nav = select('#navigation');
  function setMenu(open) {
    nav.classList.toggle('open', open);
    menu.setAttribute('aria-expanded', String(open));
    menu.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
  }
  menu.addEventListener('click', () => setMenu(menu.getAttribute('aria-expanded') !== 'true'));
  nav.addEventListener('click', () => setMenu(false));
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && nav.classList.contains('open')) {
      setMenu(false);
      menu.focus();
    }
  });
  document.addEventListener('pointerdown', (event) => {
    if (!event.target.closest('.mast') && nav.classList.contains('open')) setMenu(false);
  });
  window.matchMedia('(min-width:751px)').addEventListener('change', () => setMenu(false));

  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  const motion = select('.motion');
  let animated = !reduce.matches;
  function setMotion(on) {
    animated = on;
    motion.classList.toggle('is-paused', !on);
    motion.setAttribute('aria-label', on ? 'Pause graphics animation' : 'Play graphics animation');
    motion.title = motion.getAttribute('aria-label');
    document.body.classList.toggle('motion-off', !on);
    window.dispatchEvent(new CustomEvent('vanian:motion', {detail: on}));
    const graph = select('#relationship-map');
    if (on) graph.unpauseAnimations?.();
    else graph.pauseAnimations?.();
  }
  motion.addEventListener('click', () => setMotion(!animated));
  reduce.addEventListener('change', () => setMotion(!reduce.matches));
  setMotion(animated);
  if ('IntersectionObserver' in window) {
    const reveal = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('arrived');
        reveal.unobserve(entry.target);
      }
    }, {threshold:.13});
    document.querySelectorAll('.reveal').forEach(el => reveal.observe(el));
  }

  document.querySelectorAll('[data-open]').forEach(trigger => {
    trigger.addEventListener('click', (event) => {
      const dialog = document.getElementById(trigger.dataset.open + '-dialog');
      if (!dialog?.showModal) return;
      event.preventDefault();
      setMenu(false);
      document.body.classList.add('dialog-active');
      dialog.showModal();
      if (trigger.dataset.open === 'demo') dialog.querySelector('input').focus({preventScroll:true});
    });
  });
  document.querySelectorAll('dialog').forEach(dialog => {
    dialog.querySelector('.dismiss').addEventListener('click', () => dialog.close());
    dialog.addEventListener('click', event => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) dialog.close();
    });
    dialog.addEventListener('close', () => document.body.classList.remove('dialog-active'));
  });

  const demo = select('#demo-form');
  demo.addEventListener('submit', event => {
    event.preventDefault();
    const data = new FormData(demo);
    const name = String(data.get('name')).trim();
    const org = String(data.get('organization')).trim();
    const email = String(data.get('email')).trim();
    const interest = String(data.get('interest')).trim();
    for (const key of ['name','organization']) {
      const field = demo.elements.namedItem(key);
      if (!field.value.trim()) {
        field.setCustomValidity('Please enter ' + (key === 'name' ? 'your name.' : 'your organization.'));
        field.reportValidity();
        return;
      }
    }
    const subject = 'VANIAN demo request from ' + org;
    const body = 'Hello VANIAN,\n\nI would like to request a demo.\n\nName: ' + name + '\nWork email: ' + email + '\nOrganization: ' + org + (interest ? '\n\nI would like to explore:\n' + interest : '') + '\n\nThank you,\n' + name;
    const address = 'kattanaga5555@gmail.com';
    const emailLink = 'mailto:' + address + '?subject=' + encodeURIComponent(subject) + '&body=' + encodeURIComponent(body);
    const status = demo.querySelector('.draft-status');
    status.hidden = false;
    status.replaceChildren(document.createTextNode('If your email app did not open, email '));
    const direct = document.createElement('a');
    direct.href = emailLink; direct.textContent = address; direct.className = 'contact-email';
    status.append(direct, document.createTextNode(' or '));
    const copy = document.createElement('button');
    copy.type = 'button'; copy.className = 'copy-request'; copy.textContent = 'copy your request';
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText('To: ' + address + '\nSubject: ' + subject + '\n\n' + body); copy.textContent = 'request copied'; }
      catch {
        const fallback = document.createElement('textarea');
        fallback.readOnly = true; fallback.setAttribute('aria-label','Demo request to copy'); fallback.value = 'To: ' + address + '\nSubject: ' + subject + '\n\n' + body;
        status.append(fallback); fallback.select(); copy.remove();
      }
    });
    status.append(copy, document.createTextNode('.'));
    window.location.href = emailLink;
  });
  demo.addEventListener('input', event => {
    if (event.target.setCustomValidity) event.target.setCustomValidity('');
    demo.querySelector('.draft-status').hidden = true;
  });

  const nodes = [
    {id:'operator', name:'Operator', role:'Human operator', x:89,y:105, shape:'diamond', description:'A defence researcher authorizes a document review. The signed grant identifies the agent, the approved document and the permission to read it.'},
    {id:'grant', name:'Scoped grant', role:'Delegated permission', x:253,y:60, shape:'hex', description:'The grant permits reading one approved document. The review agent can delegate that task. Neither agent has permission to edit the file.'},
    {id:'agent', name:'Review agent', role:'Parent agent', x:265,y:177, shape:'circle', description:'The grant permits the review agent to read an approved document. The recorded read matches that grant. The agent delegates a read-only task to a child agent.'},
    {id:'child', name:'Child agent', role:'Delegated agent', x:398,y:198, shape:'circle', description:'The child inherits read-only access, then asks the tool to edit the document. The recorded request exceeds its signed permissions. Whether the file changed is a separate question.'},
    {id:'tool', name:'Document tool', role:'Enterprise tool', x:452,y:99, shape:'square', description:'The tool records an authorized read by the review agent and an out-of-scope edit request from the child. Only the read has a recorded outcome.'},
    {id:'record', name:'Document', role:'Protected resource', x:532,y:247, shape:'hex', description:'The tool records a read of the approved document. Evidence of a write is missing, so the outcome of the edit request remains unproven.'},
    {id:'process', name:'Worker process', role:'Process', x:323,y:289, shape:'square', description:'A worker starts on behalf of the child agent. A process event alone cannot establish that the worker changed the document.'},
    {id:'observer', name:'Observer', role:'Execution observer', x:100,y:250, shape:'diamond', description:'The observer records the worker starting. Investigators can compare that event with the signed grant and the separate tool record.'}
  ];
  const edges = [
    ['operator','grant','observed',-16],['grant','agent','observed',18],
    ['agent','tool','observed',-25],['agent','child','observed',12],
    ['child','tool','unusual',-14],['tool','record','observed',-15],
    ['child','process','observed',-18],['process','record','gap',17],
    ['observer','process','observed',25]
  ];
  const colors = {observed:'#ccaddf',unusual:'#ba82ff',gap:'#aaa2b7'};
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
    element(tag,{...coords,class:'body',fill:node.id==='agent'?'#312247':'#181825',stroke:node.id==='agent'?'#d1b9ff':'#9d94b9','stroke-width':1.15},group);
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
  if (!animated) svg.pauseAnimations?.();
})();
