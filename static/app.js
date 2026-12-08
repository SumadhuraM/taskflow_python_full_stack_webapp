const state = {
  user: null,
  authMode: "login",
  status: "",
  priority: "",
  search: "",
  sort: "newest",
  tasks: [],
};

const els = {
  userBar: document.getElementById("user-bar"),
  currentUsername: document.getElementById("current-username"),
  authSection: document.getElementById("auth-section"),
  dashboardSection: document.getElementById("dashboard-section"),
  tabLogin: document.getElementById("tab-login"),
  tabRegister: document.getElementById("tab-register"),
  authHeading: document.getElementById("auth-heading"),
  authForm: document.getElementById("auth-form"),
  authUsername: document.getElementById("auth-username"),
  authPassword: document.getElementById("auth-password"),
  authError: document.getElementById("auth-error"),
  authSubmitBtn: document.getElementById("auth-submit-btn"),
  fillDemoBtn: document.getElementById("fill-demo-btn"),
  logoutBtn: document.getElementById("logout-btn"),
  taskList: document.getElementById("task-list"),
  emptyState: document.getElementById("empty-state"),
  statTotal: document.getElementById("stat-total"),
  statTodo: document.getElementById("stat-todo"),
  statInProgress: document.getElementById("stat-in-progress"),
  statDone: document.getElementById("stat-done"),
  statOverdue: document.getElementById("stat-overdue"),
  searchInput: document.getElementById("search-input"),
  priorityFilter: document.getElementById("priority-filter"),
  sortSelect: document.getElementById("sort-select"),
  tabs: document.querySelectorAll(".status-tabs .tab"),
  modal: document.getElementById("task-modal"),
  modalTitle: document.getElementById("modal-title"),
  form: document.getElementById("task-form"),
  taskId: document.getElementById("task-id"),
  taskTitle: document.getElementById("task-title"),
  taskDescription: document.getElementById("task-description"),
  taskStatus: document.getElementById("task-status"),
  taskPriority: document.getElementById("task-priority"),
  taskCategory: document.getElementById("task-category"),
  taskDueDate: document.getElementById("task-due-date"),
  formError: document.getElementById("form-error"),
  toast: document.getElementById("toast"),
};

let toastTimer = null;
let searchTimer = null;

function showToast(message) {
  els.toast.textContent = message;
  els.toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    els.toast.classList.add("hidden");
  }, 2600);
}

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

function isOverdue(task) {
  if (!task.due_date || task.status === "done") return false;
  const today = new Date().toISOString().slice(0, 10);
  return task.due_date < today;
}

function setAuthMode(mode) {
  state.authMode = mode;
  els.authError.classList.add("hidden");
  els.authError.textContent = "";

  const isRegister = mode === "register";
  els.tabLogin.classList.toggle("active", !isRegister);
  els.tabRegister.classList.toggle("active", isRegister);
  els.authHeading.textContent = isRegister ? "Create your TaskFlow account" : "Sign in to TaskFlow";
  els.authSubmitBtn.textContent = isRegister ? "Create Account" : "Sign In";
  els.authPassword.autocomplete = isRegister ? "new-password" : "current-password";
}

function updateAuthView(user) {
  state.user = user;
  if (user) {
    els.currentUsername.textContent = user.username;
    els.userBar.classList.remove("hidden");
    els.authSection.classList.add("hidden");
    els.dashboardSection.classList.remove("hidden");
  } else {
    state.tasks = [];
    els.taskList.innerHTML = "";
    els.userBar.classList.add("hidden");
    els.dashboardSection.classList.add("hidden");
    els.authSection.classList.remove("hidden");
    closeModal();
  }
}

function renderStats(stats) {
  els.statTotal.textContent = stats.total ?? 0;
  els.statTodo.textContent = stats.todo ?? 0;
  els.statInProgress.textContent = stats.in_progress ?? 0;
  els.statDone.textContent = stats.done ?? 0;
  els.statOverdue.textContent = stats.overdue ?? 0;
}

function renderTasks(tasks) {
  if (!tasks.length) {
    els.taskList.innerHTML = "";
    els.emptyState.classList.remove("hidden");
    return;
  }

  els.emptyState.classList.add("hidden");
  els.taskList.innerHTML = tasks
    .map((task) => {
      const overdue = isOverdue(task);
      const dueMarkup = task.due_date
        ? `<span class="due-tag ${overdue ? "overdue" : ""}">Due ${escapeHtml(task.due_date)}${overdue ? " (Overdue)" : ""}</span>`
        : "";

      return `
        <article class="task-card ${task.status === "done" ? "is-done" : ""}" data-id="${task.id}">
          <div class="task-main">
            <div class="task-header">
              <h3 class="task-title">${escapeHtml(task.title)}</h3>
              <span class="badge badge-${escapeHtml(task.priority)}">${escapeHtml(task.priority.toUpperCase())}</span>
              <span class="badge badge-category">${escapeHtml(task.category)}</span>
            </div>
            ${task.description ? `<p class="task-desc">${escapeHtml(task.description)}</p>` : ""}
            <div class="task-meta">
              ${dueMarkup}
            </div>
          </div>
          <div class="task-actions">
            <select class="select status-select" data-action="status" data-id="${task.id}" aria-label="Change task status">
              <option value="todo" ${task.status === "todo" ? "selected" : ""}>To Do</option>
              <option value="in_progress" ${task.status === "in_progress" ? "selected" : ""}>In Progress</option>
              <option value="done" ${task.status === "done" ? "selected" : ""}>Done</option>
            </select>
            <button class="btn btn-secondary btn-sm" data-action="edit" data-id="${task.id}" type="button">Edit</button>
            <button class="btn btn-danger btn-sm" data-action="delete" data-id="${task.id}" type="button">Delete</button>
          </div>
        </article>
      `;
    })
    .join("");
}

async function checkSession() {
  const response = await fetch("/api/auth/me");
  if (!response.ok) {
    updateAuthView(null);
    return;
  }
  const data = await response.json();
  updateAuthView(data.user);
  if (data.user) {
    await fetchTasks();
  }
}

async function handleAuthSubmit(event) {
  event.preventDefault();
  els.authError.classList.add("hidden");

  const username = els.authUsername.value.trim();
  const password = els.authPassword.value;
  if (!username || !password) {
    els.authError.textContent = "Please enter both username and password.";
    els.authError.classList.remove("hidden");
    return;
  }

  const endpoint = state.authMode === "register" ? "/api/auth/register" : "/api/auth/login";
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });

  const data = await response.json();
  if (!response.ok) {
    els.authError.textContent =
      (data.details && data.details.join(" ")) || data.error || "Authentication failed.";
    els.authError.classList.remove("hidden");
    return;
  }

  els.authForm.reset();
  updateAuthView(data.user);
  await fetchTasks();
  showToast(state.authMode === "register" ? "Account created!" : `Welcome back, ${data.user.username}!`);
}

async function handleLogout() {
  await fetch("/api/auth/logout", { method: "POST" });
  updateAuthView(null);
  showToast("Signed out.");
}

async function fetchTasks() {
  const params = new URLSearchParams();
  if (state.status) params.set("status", state.status);
  if (state.priority) params.set("priority", state.priority);
  if (state.search) params.set("search", state.search);
  if (state.sort) params.set("sort", state.sort);

  const response = await fetch(`/api/tasks?${params.toString()}`);
  if (response.status === 401) {
    updateAuthView(null);
    return;
  }
  if (!response.ok) {
    showToast("Failed to load tasks.");
    return;
  }
  const data = await response.json();
  state.tasks = data.tasks;
  renderTasks(data.tasks);
  renderStats(data.stats);
}

function openModal(task = null) {
  els.formError.classList.add("hidden");
  els.formError.textContent = "";

  if (task) {
    els.modalTitle.textContent = "Edit Task";
    els.taskId.value = String(task.id);
    els.taskTitle.value = task.title;
    els.taskDescription.value = task.description || "";
    els.taskStatus.value = task.status;
    els.taskPriority.value = task.priority;
    els.taskCategory.value = task.category || "General";
    els.taskDueDate.value = task.due_date || "";
  } else {
    els.modalTitle.textContent = "New Task";
    els.taskId.value = "";
    els.form.reset();
    els.taskPriority.value = "medium";
    els.taskStatus.value = "todo";
    els.taskCategory.value = "General";
  }

  els.modal.classList.remove("hidden");
  els.taskTitle.focus();
}

function closeModal() {
  els.modal.classList.add("hidden");
}

async function handleSave(event) {
  event.preventDefault();
  const id = els.taskId.value;
  const payload = {
    title: els.taskTitle.value.trim(),
    description: els.taskDescription.value.trim(),
    status: els.taskStatus.value,
    priority: els.taskPriority.value,
    category: els.taskCategory.value.trim() || "General",
    due_date: els.taskDueDate.value || null,
  };

  if (!payload.title) {
    els.formError.textContent = "Please enter a task title.";
    els.formError.classList.remove("hidden");
    return;
  }

  const url = id ? `/api/tasks/${id}` : "/api/tasks";
  const method = id ? "PATCH" : "POST";

  const response = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (response.status === 401) {
    updateAuthView(null);
    return;
  }

  const data = await response.json();
  if (!response.ok) {
    els.formError.textContent = (data.details && data.details.join(" ")) || data.error || "Unable to save task.";
    els.formError.classList.remove("hidden");
    return;
  }

  closeModal();
  await fetchTasks();
  showToast(id ? "Task updated." : "Task created.");
}

async function handleStatusChange(id, status) {
  const response = await fetch(`/api/tasks/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });

  if (response.status === 401) {
    updateAuthView(null);
    return;
  }

  if (!response.ok) {
    showToast("Failed to update status.");
    await fetchTasks();
    return;
  }

  await fetchTasks();
  showToast("Status updated.");
}

async function handleDelete(id) {
  const task = state.tasks.find((item) => item.id === id);
  const label = task ? `"${task.title}"` : "this task";
  if (!window.confirm(`Delete ${label}?`)) return;

  const response = await fetch(`/api/tasks/${id}`, { method: "DELETE" });
  if (response.status === 401) {
    updateAuthView(null);
    return;
  }
  if (!response.ok) {
    showToast("Failed to delete task.");
    return;
  }

  await fetchTasks();
  showToast("Task deleted.");
}

function wireEvents() {
  els.tabLogin.addEventListener("click", () => setAuthMode("login"));
  els.tabRegister.addEventListener("click", () => setAuthMode("register"));
  els.authForm.addEventListener("submit", handleAuthSubmit);
  els.logoutBtn.addEventListener("click", handleLogout);
  els.fillDemoBtn.addEventListener("click", () => {
    setAuthMode("login");
    els.authUsername.value = "demo";
    els.authPassword.value = "demo1234";
  });

  document.getElementById("new-task-btn").addEventListener("click", () => openModal());
  document.getElementById("empty-create-btn").addEventListener("click", () => openModal());
  document.getElementById("close-modal-btn").addEventListener("click", closeModal);
  document.getElementById("cancel-modal-btn").addEventListener("click", closeModal);

  els.modal.addEventListener("click", (event) => {
    if (event.target === els.modal) closeModal();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !els.modal.classList.contains("hidden")) {
      closeModal();
    }
  });

  els.form.addEventListener("submit", handleSave);

  els.tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      els.tabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      state.status = tab.dataset.status || "";
      fetchTasks();
    });
  });

  els.searchInput.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.search = els.searchInput.value.trim();
      fetchTasks();
    }, 200);
  });

  els.priorityFilter.addEventListener("change", () => {
    state.priority = els.priorityFilter.value;
    fetchTasks();
  });

  els.sortSelect.addEventListener("change", () => {
    state.sort = els.sortSelect.value;
    fetchTasks();
  });

  els.taskList.addEventListener("change", (event) => {
    const target = event.target;
    if (target.dataset.action === "status") {
      handleStatusChange(Number(target.dataset.id), target.value);
    }
  });

  els.taskList.addEventListener("click", (event) => {
    const btn = event.target.closest("button[data-action]");
    if (!btn) return;
    const id = Number(btn.dataset.id);
    if (btn.dataset.action === "edit") {
      const task = state.tasks.find((item) => item.id === id);
      if (task) openModal(task);
    } else if (btn.dataset.action === "delete") {
      handleDelete(id);
    }
  });
}

wireEvents();
checkSession();
