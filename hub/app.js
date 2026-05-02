// Hub app — vanilla JS, no deps.
// Loads content from /content/*, renders markdown explainers, flashcards,
// and code-review challenges. Persists progress in localStorage.

const STORAGE_KEY = 'owasp-top10-progress-v1';
const state = {
  categories: [],
  cards: [],
  challenges: [],
  cardIdx: 0,
  crIdx: 0,
  progress: loadProgress(),
};

function loadProgress() {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY)) || {}; }
  catch { return {}; }
}
function saveProgress() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(state.progress));
  refreshProgressPreview();
}
function p() {
  state.progress.studied ??= {};
  state.progress.cards ??= {};
  state.progress.codeReview ??= {};
  return state.progress;
}

// ---------- Tiny markdown renderer (subset, safe-ish for trusted local files) ----------
function mdToHtml(md) {
  // Escape HTML first
  let s = md.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  // Code fences
  s = s.replace(/```(\w*)\n([\s\S]*?)```/g, (_, lang, code) =>
    `<pre><code class="lang-${lang}">${code}</code></pre>`);
  // Inline code
  s = s.replace(/`([^`\n]+)`/g, '<code>$1</code>');
  // Headings
  s = s.replace(/^###### (.*)$/gm, '<h6>$1</h6>')
       .replace(/^##### (.*)$/gm, '<h5>$1</h5>')
       .replace(/^#### (.*)$/gm, '<h4>$1</h4>')
       .replace(/^### (.*)$/gm, '<h3>$1</h3>')
       .replace(/^## (.*)$/gm, '<h2>$1</h2>')
       .replace(/^# (.*)$/gm, '<h1>$1</h1>');
  // Blockquote
  s = s.replace(/^&gt; (.*)$/gm, '<blockquote>$1</blockquote>');
  // Bold / italic
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
       .replace(/(^|\W)\*([^*\n]+)\*/g, '$1<em>$2</em>');
  // Links
  s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  // Tables (very minimal: header | cells, separator row of dashes)
  s = s.replace(/((?:^\|.+\|\n)+)/gm, (block) => {
    const rows = block.trim().split('\n').map(r => r.slice(1, -1).split('|').map(c => c.trim()));
    if (rows.length < 2) return block;
    const isSep = (row) => row.every(c => /^[-:]+$/.test(c));
    if (!isSep(rows[1])) return block;
    const head = rows[0], body = rows.slice(2);
    return '<table><thead><tr>' + head.map(c => `<th>${c}</th>`).join('') + '</tr></thead><tbody>' +
      body.map(r => '<tr>' + r.map(c => `<td>${c}</td>`).join('') + '</tr>').join('') +
      '</tbody></table>';
  });
  // Lists
  s = s.replace(/(?:^- .+(?:\n|$))+/gm, (block) =>
    '<ul>' + block.trim().split('\n').map(l => '<li>' + l.replace(/^- /, '') + '</li>').join('') + '</ul>');
  s = s.replace(/(?:^\d+\. .+(?:\n|$))+/gm, (block) =>
    '<ol>' + block.trim().split('\n').map(l => '<li>' + l.replace(/^\d+\. /, '') + '</li>').join('') + '</ol>');
  // Paragraphs (anything not already a block)
  s = s.split(/\n{2,}/).map(chunk => {
    if (/^\s*<(h[1-6]|ul|ol|pre|blockquote|table)/.test(chunk.trim())) return chunk;
    return chunk.trim() ? `<p>${chunk.trim().replace(/\n/g, ' ')}</p>` : '';
  }).join('\n');
  return s;
}

// ---------- Tabs ----------
document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('view-' + btn.dataset.view).classList.add('active');
    if (btn.dataset.view === 'export') refreshProgressPreview();
  });
});

// ---------- Categories ----------
async function loadCategories() {
  const res = await fetch('content/categories.json');
  const data = await res.json();
  state.categories = data.categories;
  renderCategoryList();
  populateFilter('card-filter');
  populateFilter('cr-filter');
}

function renderCategoryList() {
  const grid = document.getElementById('category-list');
  grid.innerHTML = '';
  for (const cat of state.categories) {
    const card = document.createElement('div');
    card.className = 'cat-card' + (p().studied[cat.id] ? ' done' : '');
    card.innerHTML = `
      <div class="meta">
        <span class="id">${cat.id}</span>
        <span class="lab-status ${cat.labStatus}">${cat.labStatus}</span>
      </div>
      <div class="title">${cat.title}</div>
      <div class="summary">${cat.summary}</div>
    `;
    card.addEventListener('click', () => showExplainer(cat));
    grid.appendChild(card);
  }
}

async function showExplainer(cat) {
  document.getElementById('category-list').hidden = true;
  const article = document.getElementById('explainer');
  article.hidden = false;
  document.getElementById('lab-node').href = cat.endpoints.node;
  document.getElementById('lab-python').href = cat.endpoints.python;
  const res = await fetch(`content/explainers/${cat.id}.md`);
  const md = await res.text();
  document.getElementById('explainer-content').innerHTML = mdToHtml(md);
  const cb = document.getElementById('complete-checkbox');
  cb.checked = !!p().studied[cat.id];
  cb.onchange = () => {
    p().studied[cat.id] = cb.checked;
    saveProgress();
    renderCategoryList();
  };
}

document.querySelector('[data-back]').addEventListener('click', () => {
  document.getElementById('explainer').hidden = true;
  document.getElementById('category-list').hidden = false;
});

function populateFilter(selectId) {
  const sel = document.getElementById(selectId);
  for (const cat of state.categories) {
    const opt = document.createElement('option');
    opt.value = cat.id;
    opt.textContent = `${cat.id} — ${cat.title}`;
    sel.appendChild(opt);
  }
}

// ---------- Flashcards ----------
async function loadCards() {
  const res = await fetch('content/flashcards/all.json');
  const data = await res.json();
  state.cards = data.cards;
  state.cardsFiltered = state.cards;
  renderCard();
}
function renderCard() {
  const cards = state.cardsFiltered;
  document.getElementById('card-total').textContent = cards.length;
  if (!cards.length) {
    document.getElementById('card-q').textContent = 'No cards in this filter.';
    document.getElementById('card-a').hidden = true;
    document.getElementById('card-pos').textContent = 0;
    return;
  }
  state.cardIdx = ((state.cardIdx % cards.length) + cards.length) % cards.length;
  const c = cards[state.cardIdx];
  document.getElementById('card-pos').textContent = state.cardIdx + 1;
  document.getElementById('card-cat').textContent = `${c.category} · ${c.id}`;
  document.getElementById('card-q').textContent = c.q;
  const a = document.getElementById('card-a');
  a.innerHTML = mdToHtml(c.a);
  a.hidden = true;
  document.getElementById('card-flip').textContent = 'Show answer';
  document.getElementById('card-rate').hidden = true;
}
document.getElementById('card-flip').addEventListener('click', () => {
  const a = document.getElementById('card-a');
  a.hidden = !a.hidden;
  document.getElementById('card-flip').textContent = a.hidden ? 'Show answer' : 'Hide answer';
  document.getElementById('card-rate').hidden = a.hidden;
});
document.getElementById('card-prev').addEventListener('click', () => { state.cardIdx--; renderCard(); });
document.getElementById('card-next').addEventListener('click', () => { state.cardIdx++; renderCard(); });
document.getElementById('card-shuffle').addEventListener('click', () => {
  state.cardsFiltered = [...state.cardsFiltered].sort(() => Math.random() - 0.5);
  state.cardIdx = 0;
  renderCard();
});
document.getElementById('card-filter').addEventListener('change', (e) => {
  state.cardsFiltered = e.target.value
    ? state.cards.filter(c => c.category === e.target.value)
    : state.cards;
  state.cardIdx = 0;
  renderCard();
});
document.querySelectorAll('#card-rate button[data-rate]').forEach(btn => {
  btn.addEventListener('click', () => {
    const c = state.cardsFiltered[state.cardIdx];
    p().cards[c.id] = { rate: btn.dataset.rate, ts: Date.now() };
    saveProgress();
    state.cardIdx++;
    renderCard();
  });
});

// ---------- Code review ----------
async function loadChallenges() {
  const res = await fetch('content/code-review/challenges.json');
  const data = await res.json();
  state.challenges = data.challenges;
  state.challengesFiltered = state.challenges;
  renderChallenge();
}
function renderChallenge() {
  const list = state.challengesFiltered;
  document.getElementById('cr-total').textContent = list.length;
  if (!list.length) {
    document.getElementById('cr-title').textContent = 'No challenges in this filter.';
    document.getElementById('cr-code').textContent = '';
    document.getElementById('cr-answer').hidden = true;
    return;
  }
  state.crIdx = ((state.crIdx % list.length) + list.length) % list.length;
  const c = list[state.crIdx];
  document.getElementById('cr-pos').textContent = state.crIdx + 1;
  document.getElementById('cr-cat').textContent = `${c.category} · ${c.language} · ${c.id}`;
  document.getElementById('cr-title').textContent = c.title;
  document.getElementById('cr-code').textContent = c.code;
  document.getElementById('cr-guess').value = (p().codeReview[c.id]?.guess) || '';
  const ans = document.getElementById('cr-answer');
  ans.innerHTML = mdToHtml(c.answer + (c.cwe ? `\n\n*${c.cwe}*` : ''));
  ans.hidden = true;
  document.getElementById('cr-reveal').textContent = 'Reveal answer';
}
document.getElementById('cr-reveal').addEventListener('click', () => {
  const ans = document.getElementById('cr-answer');
  ans.hidden = !ans.hidden;
  document.getElementById('cr-reveal').textContent = ans.hidden ? 'Reveal answer' : 'Hide answer';
  if (!ans.hidden) {
    const c = state.challengesFiltered[state.crIdx];
    p().codeReview[c.id] = {
      guess: document.getElementById('cr-guess').value,
      revealedAt: Date.now(),
    };
    saveProgress();
  }
});
document.getElementById('cr-prev').addEventListener('click', () => { state.crIdx--; renderChallenge(); });
document.getElementById('cr-next').addEventListener('click', () => { state.crIdx++; renderChallenge(); });
document.getElementById('cr-filter').addEventListener('change', (e) => {
  state.challengesFiltered = e.target.value
    ? state.challenges.filter(c => c.category === e.target.value)
    : state.challenges;
  state.crIdx = 0;
  renderChallenge();
});

// ---------- Export ----------
function refreshProgressPreview() {
  document.getElementById('progress-preview').textContent = JSON.stringify(state.progress, null, 2);
}
function download(filename, content, type = 'text/plain') {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}
document.getElementById('export-progress').addEventListener('click', () =>
  download('owasp-progress.json', JSON.stringify(state.progress, null, 2), 'application/json'));
document.getElementById('export-cheatsheet').addEventListener('click', async () => {
  const parts = ['# OWASP Top 10 — Personal Cheat Sheet\n'];
  for (const cat of state.categories) {
    const r = await fetch(`content/explainers/${cat.id}.md`);
    parts.push(await r.text(), '\n---\n');
  }
  download('owasp-cheatsheet.md', parts.join('\n'), 'text/markdown');
});
document.getElementById('reset-progress').addEventListener('click', () => {
  if (!confirm('Wipe all local progress?')) return;
  localStorage.removeItem(STORAGE_KEY);
  state.progress = {};
  refreshProgressPreview();
  renderCategoryList();
});

// ---------- Boot ----------
(async function init() {
  await loadCategories();
  await loadCards();
  await loadChallenges();
  refreshProgressPreview();
})();
