// HTML contains all results, reports and links even without scripting.
const tools = document.querySelector('.tools');
const search = tools.querySelector('input');
const filters = [...tools.querySelectorAll('button')];
const profiles = [...document.querySelectorAll('tbody')];
const directory = document.querySelector('#directory');
const listings = [...directory.querySelectorAll('[data-search]')];
const empty = document.querySelector('#empty');
let kind = 'All profiles';
let previouslyOpen = false;
let searching = false;

function toggle(row, expanded) {
  row.querySelector('button').setAttribute('aria-expanded', String(expanded));
  row.lastElementChild.hidden = !expanded;
}

function update() {
  const query = search.value.trim().toLowerCase();
  const matches = row => (kind === 'All profiles' || row.dataset.kind === kind)
    && row.dataset.search.toLowerCase().includes(query);
  for (const button of filters) {
    button.setAttribute('aria-pressed', String(button.dataset.filter === kind));
  }
  for (const row of profiles) row.hidden = !matches(row);
  const count = profiles.filter(row => !row.hidden).length;
  empty.hidden = count > 0;
  document.querySelector('table').hidden = !count;
  for (const item of listings) item.hidden = !matches(item);
  for (const group of directory.querySelectorAll('section')) {
    group.hidden = !group.querySelector('details:not([hidden])');
  }
  const other = listings.filter(row => !row.hidden).length;
  empty.querySelector('span').textContent = other && query ? 'Matches in other networks below.' : 'No matching profile.';
  directory.hidden = !other;
  directory.querySelector('summary small').textContent = other;
  if (query && !searching) previouslyOpen = directory.open;
  if (query) directory.open = other > 0;
  else if (searching) directory.open = previouslyOpen;
  searching = Boolean(query);
  document.querySelector('#count').textContent = count + ' profiles and ' + other + ' other networks';
}

for (const row of profiles) {
  toggle(row, false);
  row.firstElementChild.addEventListener('click', () => toggle(row, row.lastElementChild.hidden));
}
for (const button of filters) {
  button.addEventListener('click', () => {
    kind = button.dataset.filter;
    update();
  });
}
empty.querySelector('button').addEventListener('click', () => {
  search.value = '';
  kind = 'All profiles';
  update();
  search.focus();
});
search.addEventListener('input', update);
tools.hidden = false;
update();

function reveal() {
  const row = profiles.find(item => item.id === location.hash.slice(1));
  if (!row) return;
  kind = 'All profiles';
  search.value = '';
  update();
  toggle(row, true);
  row.scrollIntoView({block: 'start'});
}
window.addEventListener('hashchange', reveal);
reveal();
