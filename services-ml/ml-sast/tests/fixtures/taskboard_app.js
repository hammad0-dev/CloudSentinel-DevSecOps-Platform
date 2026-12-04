'use strict';

(function () {
  const list = document.getElementById('task-list');
  const empty = document.getElementById('empty');
  const counter = document.getElementById('counter');
  const message = document.getElementById('message');
  const form = document.getElementById('task-form');
  const input = document.getElementById('title');
  const refreshBtn = document.getElementById('refresh');
  const clock = document.getElementById('clock');

  function setTier(name, level, text) {
    const dot = document.getElementById('dot-' + name);
    const state = document.getElementById('state-' + name);
    dot.className = 'dot ' + level;
    state.textContent = text;
  }

  function showMessage(text) {
    message.textContent = text || '';
  }

  async function api(path, options) {
    const res = await fetch('/api' + path, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
    let body = null;
    if (res.status !== 204) {
      try { body = await res.json(); } catch (e) { body = null; }
    }
    if (!res.ok) {
      const reason = body && body.error ? body.error : 'request failed (' + res.status + ')';
      throw new Error(reason);
    }
    return body;
  }

  function formatTime(value) {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? '' : d.toLocaleString();
  }

  function renderTasks(tasks) {
    list.replaceChildren();
    tasks.forEach(function (task) {
      const item = document.createElement('li');
      item.className = 'task' + (task.done ? ' done' : '');

      const box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = Boolean(task.done);
      box.setAttribute('aria-label', 'Mark task as done');
      box.addEventListener('change', function () { toggleTask(task.id); });

      const title = document.createElement('span');
      title.className = 'title';
      title.textContent = task.title;

      const when = document.createElement('span');
      when.className = 'when';
      when.textContent = formatTime(task.created_at);

      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'remove';
      remove.textContent = 'Delete';
      remove.addEventListener('click', function () { deleteTask(task.id); });

      item.append(box, title, when, remove);
      list.appendChild(item);
    });
    const open = tasks.filter(function (t) { return !t.done; }).length;
    counter.textContent = open + ' open';
    empty.hidden = tasks.length > 0;
  }

  async function checkTiers() {
    setTier('frontend', 'ok', 'serving');

    try {
      await api('/health');
      setTier('api', 'ok', 'healthy');
    } catch (e) {
      setTier('api', 'bad', 'unreachable');
      setTier('db', 'bad', 'unknown');
      return false;
    }

    try {
      const status = await api('/db-status');
      if (status.database === 'connected') {
        setTier('db', 'ok', 'connected');
        return true;
      }
      setTier('db', 'warn', status.database);
    } catch (e) {
      setTier('db', 'bad', 'unreachable');
    }
    return false;
  }

  async function loadTasks() {
    try {
      renderTasks(await api('/tasks'));
      showMessage('');
    } catch (e) {
      renderTasks([]);
      showMessage('Tasks unavailable: ' + e.message);
    }
  }

  async function refresh() {
    const dbReady = await checkTiers();
    form.querySelector('button').disabled = !dbReady;
    if (dbReady) {
      await loadTasks();
    } else {
      renderTasks([]);
      showMessage('The database tier is not ready, so tasks cannot be stored yet.');
    }
  }

  async function toggleTask(id) {
    try { await api('/tasks/' + id, { method: 'PATCH' }); } catch (e) { showMessage(e.message); }
    await loadTasks();
  }

  async function deleteTask(id) {
    try { await api('/tasks/' + id, { method: 'DELETE' }); } catch (e) { showMessage(e.message); }
    await loadTasks();
  }

  form.addEventListener('submit', async function (event) {
    event.preventDefault();
    const title = input.value.trim();
    if (!title) return;
    try {
      await api('/tasks', { method: 'POST', body: JSON.stringify({ title: title }) });
      input.value = '';
      await loadTasks();
    } catch (e) {
      showMessage(e.message);
    }
  });

  refreshBtn.addEventListener('click', refresh);

  function tick() { clock.textContent = new Date().toLocaleTimeString(); }
  tick();
  setInterval(tick, 1000);

  refresh();
})();
