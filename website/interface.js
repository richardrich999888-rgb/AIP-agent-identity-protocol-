'use strict';

const find = (selector, root = document) => root.querySelector(selector);
const findAll = (selector, root = document) => [...root.querySelectorAll(selector)];
const nav = find('#navigation');
const menuToggle = find('.menu-toggle');
const menus = findAll('.nav-drop');
const desktop = matchMedia('(min-width:781px)');

function closeDropdowns(except) {
  for (const menu of menus) {
    if (menu !== except) menu.open = false;
  }
}

function setMenu(open) {
  nav.classList.toggle('open', open);
  menuToggle.setAttribute('aria-expanded', String(open));
  menuToggle.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
  if (!open) closeDropdowns();
}

menuToggle.addEventListener('click', () => setMenu(!nav.classList.contains('open')));
desktop.addEventListener('change', () => setMenu(false));
for (const menu of menus) {
  find('summary', menu).addEventListener('click', () => closeDropdowns(menu));
}
nav.addEventListener('click', event => {
  if (event.target.closest('a')) setMenu(false);
});
document.addEventListener('pointerdown', event => {
  if (!event.target.closest('.mast')) setMenu(false);
});
nav.addEventListener('focusout', event => {
  if (event.relatedTarget && !nav.contains(event.relatedTarget)) closeDropdowns();
});
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || find('dialog[open]')) return;
  const openMenu = menus.find(menu => menu.open);
  if (openMenu) {
    openMenu.open = false;
    find('summary', openMenu).focus();
  } else if (nav.classList.contains('open')) {
    setMenu(false);
    menuToggle.focus();
  }
});
find('.news button').addEventListener('click', () => {
  find('.news').hidden = true;
  find('.mast .brand').focus();
});

// Each tour state shows the evidence available at that point in a proposed workflow.
const tour = [
  {name:'Mandate', state:'Signed mandate', amount:'₹25,000 limit', fields:[['Issuer','Finance manager'],['Agent scope','Prepare instruction'],['Beneficiary','Approved supplier']], title:'Inspect the grant', copy:'The manager authorizes the agent to prepare a supplier instruction within this limit. Release authority stays with the manager.'},
  {name:'Review', state:'Draft instruction', amount:'₹25,000 proposed', fields:[['Invoice','Within delegated limit'],['Prepared by','Payments agent'],['Release decision','Manager approval required']], title:'Review the instruction', copy:'The agent checked the amount and supplier. The prepared instruction goes to the named approver before funds can be released.'},
  {name:'Evidence', state:'Settlement review', amount:'₹25,000 instruction', fields:[['Approval record','Manager approved'],['Provider reference','Awaiting confirmation'],['Ledger status','Open for review']], title:'Check the evidence', copy:'Approval establishes who authorized release. The reviewer keeps settlement open until a matching provider confirmation arrives.'}
];
const tourNav = find('.tour-nav');
const tourBack = find('#tour-back');
const tourNext = find('#tour-next');
let tourIndex = 0;
tour.forEach((step, index) => {
  const item = document.createElement('li');
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = step.name;
  button.addEventListener('click', () => showTour(index));
  item.append(button);
  tourNav.append(item);
});
function replaceFields(container, fields) {
  const rows = fields.map(([label, value]) => {
    const row = document.createElement('div');
    const key = document.createElement('dt');
    const detail = document.createElement('dd');
    key.textContent = label;
    detail.textContent = value;
    row.append(key, detail);
    return row;
  });
  container.replaceChildren(...rows);
}
function showTour(index) {
  tourIndex = index;
  const step = tour[index];
  findAll('button', tourNav).forEach((button, i) => {
    if (i === index) button.setAttribute('aria-current','step');
    else button.removeAttribute('aria-current');
  });
  find('#tour-state').textContent = step.state;
  find('#tour-amount').textContent = step.amount;
  find('#tour-step').textContent = step.title;
  find('#tour-copy').textContent = step.copy;
  replaceFields(find('#tour-fields'), step.fields);
  tourBack.hidden = index === 0;
  tourNext.textContent = index === tour.length - 1 ? 'Finish tour' : 'Next step';
}
tourNext.addEventListener('click', () => {
  if (tourIndex === tour.length - 1) find('#tour-dialog').close();
  else showTour(tourIndex + 1);
});
tourBack.addEventListener('click', () => showTour(Math.max(0, tourIndex - 1)));

const film = find('#film-dialog video');
for (const opener of findAll('[data-open]')) {
  opener.addEventListener('click', event => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const name = opener.dataset.open;
    const dialog = document.getElementById(name + '-dialog');
    if (name === 'tour') showTour(0);
    dialog.showModal();
    if (name === 'film') {
      film.currentTime = 0;
      film.play().catch(() => {}); // Native controls remain available if the browser requires a second gesture.
    }
  });
}
for (const dialog of findAll('dialog')) {
  find('.dismiss', dialog).addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', event => {
    if (event.target === dialog) dialog.close();
  });
}
find('#film-dialog').addEventListener('close', () => film.pause());
  const demo = find('#demo-form');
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

const solutions = [
  {id:'accounts-payable', name:'Accounts payable', title:'Prepare the right supplier instruction', copy:'A finance agent can compare an invoice with the purchase order and the beneficiary in its mandate.', checks:['Match invoice and order details','Check the amount against the signed limit','Route a mismatch to a human reviewer'], doc:'Invoice review',record:'Supplier invoice', steps:['Purchase order matched','Beneficiary checked','Manager review'],color:'#dce3f6'},
  {id:'treasury', name:'Treasury',title:'Prepare transfers within a treasury mandate',copy:'A proposed treasury agent assembles the cash position and prepares a transfer for an authorized reviewer.',checks:['Gather the approved account balances','Limit proposals to designated accounts','Escalate amounts beyond the mandate'],doc:'Treasury review',record:'Transfer proposal',steps:['Cash position prepared','Account scope checked','Treasurer review'],color:'#d8e8e4'},
  {id:'reconciliation',name:'Reconciliation',title:'Find the record behind a ledger entry',copy:'A reconciliation agent would match an approved instruction to its provider reference and ledger entry.',checks:['Match amount and beneficiary','Link the external provider reference','Leave unmatched entries open'],doc:'Reconciliation',record:'Settlement record',steps:['Instruction located','Approval linked','Provider reference pending'],color:'#fae4bf'},
  {id:'exceptions',name:'Exceptions',title:'Bring the right evidence to a reviewer',copy:'When the amount, beneficiary or provider reference differs, a proposed exception workflow gathers the available records for a person to resolve.',checks:['Identify the conflicting or missing field','Gather the grant and supporting events','Assign an owner for the open question'],doc:'Exception review',record:'Beneficiary mismatch',steps:['Mismatch identified','Mandate attached','Owner review'],color:'#e4dded'}
];
const tabs = find('.tabs');
const panel = find('#solution-panel');
const tabButtons = [];
function fillList(container, items) {
  container.replaceChildren(...items.map(text => {
    const item = document.createElement('li');
    item.textContent = text;
    return item;
  }));
}
function chooseSolution(index) {
  const item = solutions[index];
  tabButtons.forEach((tab, i) => {
    tab.setAttribute('aria-selected', String(i === index));
    tab.tabIndex = i === index ? 0 : -1;
  });
  panel.setAttribute('aria-labelledby', item.id);
  find('#sol-title').textContent = item.title;
  find('#sol-copy').textContent = item.copy;
  find('#sol-doc').textContent = item.doc;
  find('#sol-record').textContent = item.record;
  find('.sol-figure').style.backgroundColor = item.color;
  fillList(find('#sol-list'), item.checks);
  fillList(find('#sol-steps'), item.steps);
}
solutions.forEach((item, index) => {
  const button = document.createElement('button');
  button.type = 'button';
  button.id = item.id;
  button.textContent = item.name;
  button.setAttribute('role','tab');
  button.setAttribute('aria-controls',panel.id);
  button.addEventListener('click', () => chooseSolution(index));
  button.addEventListener('keydown', event => {
    let next = index;
    if (event.key === 'ArrowRight') next = (index + 1) % solutions.length;
    else if (event.key === 'ArrowLeft') next = (index + solutions.length - 1) % solutions.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = solutions.length - 1;
    else return;
    event.preventDefault();
    chooseSolution(next);
    tabButtons[next].focus();
  });
  tabButtons.push(button);
  tabs.append(button);
});
function matchSolutionHash(hash) {
  const index = solutions.findIndex(s => '#' + s.id === hash);
  if (index >= 0) chooseSolution(index);
}
chooseSolution(0);
matchSolutionHash(location.hash);
window.addEventListener('hashchange', () => matchSolutionHash(location.hash));
for (const link of findAll('a[href^="#"]')) {
  link.addEventListener('click', () => matchSolutionHash(link.hash));
}

const proof = [
  ['Working research prototype', 'Agent Identity Protocol', 'Signed delegation records connect an agent to the person or agent that granted authority. Reviewers can inspect the scope and verify the record offline.'],
  ['Working research prototype', 'Sniffer Dog', 'An independent observer records supported Linux execution events. Linking those events to signed mandates is part of VANIAN’s ongoing research.'],
  ['Under development', 'Payment orchestration', 'Provider integration, settlement confirmation and automated reconciliation are development objectives. The payment tour illustrates how the proposed review would work.']
];
let proofIndex = 0;
function showProof(index) {
  proofIndex = (index + proof.length) % proof.length;
  const [state, title, copy] = proof[proofIndex];
  find('#proof-state').textContent = state;
  find('#proof-title').textContent = title;
  find('#proof-copy').textContent = copy;
  findAll('.proof-count i').forEach((item, i) => item.classList.toggle('active', i === proofIndex));
}
find('#proof-prev').addEventListener('click', () => showProof(proofIndex - 1));
find('#proof-next').addEventListener('click', () => showProof(proofIndex + 1));
showProof(0);
