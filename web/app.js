"use strict";

const $ = id => document.getElementById(id);
const dialog = $("confirm");
const guardDialog = $("guard-confirm");
const updateDialog = $("update-confirm");
const passwordDialog = $("password-dialog");
const password = $("password");
const ownerFields = {
  setup: ["setup-code", "setup-password", "setup-confirm"],
  password: ["current-password", "new-password", "confirm-password"],
};
const source = $("source");
const search = $("search");
const sort = $("sort");
const updates = window.BroadcastChannel ? new BroadcastChannel("blanc-panel") : null;
let pollTimer, retryTimer, syncPending = false;
let results = new Map();
let state, pending, guardChange, busy = false;
let updateOffer, offerID, offerTimer;
let updateDeadline = 0, readingUpdate = false;
const updateWait = 4 * 60 * 1000;
const updateUnknown = "Не удалось подтвердить результат обновления. Проверьте версию панели и состояние пакета по SSH.";

async function request(action, body, expectedTarget) {
  const options = {
    method: body ? "POST" : "GET",
    credentials: "same-origin",
    mode: "same-origin",
    redirect: "error",
    cache: "no-store",
  };
  if (body) {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(body);
  }
  const controller = new AbortController();
  const timeout = action === "update" ? 6000 : action === "update/install" ? 30000 : 125000;
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch("/api/" + action, { ...options, signal: controller.signal });
    if (response.status === 204 && (action === "logout" || ownerFields[action])) return null;
    if (response.ok && ownerFields[action]) throw new Error("Invalid password response");
    const value = await response.json();
    if (!response.ok) throw { status: response.status, message: value.error, setupRequired: value.setupRequired === true };
    if (action === "update/check" || action === "update/install") {
      const u = value?.update;
      const install = action === "update/install";
      if (response.status !== (install ? 202 : 200) || !u?.installed || !value.revision ||
          !value.probe || !Array.isArray(value.locations) ||
          install && !u.unavailable && (u.target !== expectedTarget || !u.installing && !u.result)) {
        throw new Error("Invalid update response");
      }
    }
    return value;
  } finally {
    clearTimeout(timer);
  }
}

function setError(id, message = "") {
  $(id).textContent = message;
  $(id).hidden = !message;
}

function notice(message = "", error = false) {
  $("message").textContent = message;
  $("notice").hidden = !message;
  $("notice").classList.toggle("warning", error);
  $("notice").querySelector("use").setAttribute("href", error ? "#i-alert" : "#i-check");
}

function reveal(id, show) {
  const button = $("show-" + id);
  $(id).type = show ? "text" : "password";
  button.setAttribute("aria-label", (show ? "Скрыть " : "Показать ") + button.dataset.subject);
  button.querySelector("use").setAttribute("href", show ? "#i-hide" : "#i-eye");
}

function clearOwnerForm(action, reset = false) {
  setError(action + "-error");
  for (const id of ownerFields[action]) {
    $(id).setAttribute("aria-invalid", "false");
    if (reset) {
      $(id).value = "";
      reveal(id, false);
    }
  }
}

function ownerError(action, message, field) {
  setError(action + "-error", message);
  if (field) {
    field.setAttribute("aria-invalid", "true");
    field.focus();
  }
}

function submitOwner(action) {
  const setup = action === "setup";
  if (busy) return;
  if (setup ? $("setup-form").hidden || $("login").hidden : !passwordDialog.open || !state || changeLocked()) return;
  clearOwnerForm(action);
  const [proof, next, confirm] = ownerFields[action].map($);
  const newPassword = next.value;
  const confirmPassword = confirm.value;
  if (/^\p{White_Space}*$/u.test(proof.value)) {
    return ownerError(action, setup ? "Вставьте одноразовый код из Entware." : "Введите текущий пароль.", proof);
  }
  // The server counts code points. HTML maxlength counts UTF-16 code units.
  if (!/^.{15,128}$/su.test(newPassword)) {
    return ownerError(action, "Введите от 15 до 128 символов.", next);
  }
  if (/[\p{Cc}\p{Cs}]/u.test(newPassword) || /^\p{White_Space}+$/u.test(newPassword)) {
    return ownerError(action, "Уберите управляющие знаки. Пароль не может состоять только из пробелов.", next);
  }
  if (newPassword === proof.value) {
    return ownerError(action, setup ? "Пароль должен отличаться от одноразового кода." : "Новый пароль должен отличаться от текущего.", next);
  }
  if (newPassword !== confirmPassword) return ownerError(action, "Пароли не совпадают. Повторите новый пароль.", confirm);
  run(action, { [setup ? "code" : "currentPassword"]: proof.value, newPassword, confirmPassword });
}

function clearCredentials() {
  if (passwordDialog.open) passwordDialog.close();
  clearOwnerForm("password", true);
  clearOwnerForm("setup", true);
  password.value = "";
  reveal("password", false);
}

function signedOut(message = "", setup = false) {
  clearTimeout(pollTimer);
  clearTimeout(retryTimer);
  state = pending = guardChange = updateOffer = null;
  renderUpdate();
  results.clear();
  for (const el of document.querySelectorAll(".exit")) showExit(el, null);
  $("best-name").textContent = $("best-time").textContent = $("probe-info").textContent = "";
  $("choose-best").onclick = null;
  if (dialog.open) dialog.close();
  if (guardDialog.open) guardDialog.close();
  clearCredentials();
  $("guard-state").textContent = $("guard-error").textContent = $("guard-target").textContent = "";
  $("boot-state").textContent = $("boot-note").textContent = "";
  renderProfile();
  source.value = search.value = "";
  $("list").replaceChildren();
  $("target").textContent = $("current").textContent = $("current-details").textContent = "";
  notice();
  $("initial").hidden = $("dashboard").hidden = true;
  $("login").hidden = false;
  $("login-form").hidden = setup;
  $("setup-form").hidden = !setup;
  $("login-hint").hidden = false;
  setError("login-success");
  setError("copy-status");
  setError("login-error", message);
  (setup ? $("setup-code") : password).focus();
}

function passwordSaved(setup) {
  signedOut();
  $("login-hint").hidden = true;
  setError("login-success", setup ? "Пароль создан. Войдите в панель с новым паролем."
    : "Пароль изменён. Все сеансы завершены. Войдите с новым паролем.");
}

function importForm(open) {
  $("import-form").hidden = !open;
  $("change").setAttribute("aria-expanded", String(open));
  setError("import-error");
  source.value = "";
  if (open && state.locations.length) source.focus();
}

function protocol(item) {
  const transport = { tcp: "TCP", ws: "WebSocket", xhttp: "XHTTP", grpc: "gRPC" };
  return (transport[item.network] || "") + " · " + (item.security === "reality" ? "Reality" : "TLS");
}

function normalize(text) {
  return text.toLocaleLowerCase("ru").replaceAll("ё", "е").trim();
}

const regions = typeof Intl.DisplayNames === "function"
  ? new Intl.DisplayNames(["ru"], { type: "region" }) : null;

function exitCountry(code) {
  if (!/^[A-Z]{2}$/.test(code || "")) return "Страна не определена";
  const flag = String.fromCodePoint(...Array.from(code, c => 127397 + c.charCodeAt(0)));
  return flag + " " + (code === "US" ? "США" : regions?.of(code) || code);
}

function showExit(el, result) {
  el.replaceChildren();
  el.hidden = result?.status !== "ok";
  if (el.hidden) return;
  if (!result.exitIp) {
    el.textContent = "IP выхода не определён";
    return;
  }
  const ip = document.createElement("span");
  ip.className = "exit-ip";
  ip.textContent = result.exitIp;
  const country = document.createElement("span");
  country.textContent = "Выход " + exitCountry(result.country);
  el.append(country, " ", ip);
}

function orderedLocations() {
  if (sort.value === "feed") return state.locations;
  const direction = sort.value === "asc" ? 1 : -1;
  return state.locations.slice().sort((a, b) => {
    const left = results.get(a.id)?.ms;
    const right = results.get(b.id)?.ms;
    if (!left || !right) return Number(!left) - Number(!right);
    return direction * (left - right);
  });
}

function homeReady() {
  const p = state?.profile;
  return !!(state?.guard && !state.homeError && p?.address && p.prefix && p.bridge && !p.error);
}

function policyReady() {
  const p = state?.profile;
  return homeReady() && !!(p.policy && p.policyName && p.mark && p.table4 && p.table6 && !p.policyError);
}

function providerReady() {
  return policyReady() && !!state.profile.wan && !state.profile.wanError;
}

function guardProblem() {
  const g = state.guard;
  return !homeReady() || !!g.error || g.enabled !== g.active || !!g.bootError || !!g.bootActive !== !!g.bootEnabled
    || (g.enabled && !policyReady()) || (!!g.bootEnabled && (!providerReady() || state.bootMismatch !== false));
}

function changeLocked() {
  return state.probe.running || !!state.update?.installing;
}

function guardAllowed(enabled, boot = false) {
  const g = state?.guard;
  if (!g || changeLocked()) return false;
  if (boot) {
    return providerReady() && state.bootMismatch === false && g.enabled && (!!g.bootEnabled || (enabled && g.active && !guardProblem()));
  }
  if (g.bootEnabled) return false;
  return enabled ? policyReady() : homeReady() || !!state.emergencyOff;
}

function renderProfile() {
  const p = state?.profile;
  $("profile").hidden = !p;
  $("profile-url").textContent = p?.url || "";
  $("profile-arch").textContent = p?.arch || "";
  $("profile-home").textContent = p?.address ? p.address + "/" + p.prefix + " · " + p.bridge : "";
  $("profile-policy").textContent = p?.policy ? p.policyName + " · " + p.policy : "";
  $("profile-mark").textContent = p?.mark ? "0x" + p.mark : "";
  $("profile-tables").textContent = p?.table4 && p.table6 ? p.table4 + " / " + p.table6 : "";
  $("profile-wan").textContent = p?.wan || "";
  setError("profile-error", state?.homeError || p?.error || p?.policyError || p?.wanError);
}

function updateMessage(message = "", warning = false, waiting = false) {
  setError("update-status", message);
  $("update-status").classList.toggle("warning", warning);
  $("update-status").classList.toggle("busy", waiting);
}

function hasOffer(u) {
  return u?.checked && u.available && u.id && !u.installing && !u.unavailable && !u.error && !u.result;
}

// The server checks the actual expiry, including for offers made in another
// tab. Also dismiss a confirmation left open in this tab for ten minutes.
function watchOffer(id) {
  if (id === offerID) return;
  clearTimeout(offerTimer);
  offerID = id;
  if (!id) return;
  offerTimer = setTimeout(() => {
    if (state?.update?.id !== id) return;
    state.update = { installed: state.update.installed, checked: false, installing: false };
    renderUpdate();
    updateMessage("Предложение устарело. Повторите проверку обновлений.", true);
  }, 10 * 60 * 1000);
}

function renderUpdate() {
  const u = state?.update;
  const offered = hasOffer(u);
  watchOffer(offered ? u.id : null);
  if (updateDialog.open && (!offered || updateOffer?.id !== u.id || updateOffer.revision !== state.revision ||
      updateOffer.available !== u.available || !homeReady() || changeLocked())) updateDialog.close();
  $("panel-update").hidden = !u;
  $("panel-version").textContent = u?.installed || "";
  $("update-install").hidden = !offered;
  $("update-install").textContent = offered ? "Установить " + u.available : "";
  $("update-check").hidden = !!u?.installing;
  $("update-retry").hidden = true;
  if (u?.installing) {
    if (!updateDeadline) updateDeadline = Date.now() + updateWait;
    if (Date.now() >= updateDeadline) {
      $("update-retry").hidden = false;
      updateMessage(updateUnknown, true);
    } else {
      const target = u.target ? " " + u.target : "";
      updateMessage("Устанавливаем обновление" + target + ". Ждём перезапуска панели…", false, true);
    }
    return;
  }
  updateDeadline = 0;
  if (!u || offered) updateMessage();
  else if (u.error || u.unavailable || u.result === "failed") updateMessage(u.error || updateUnknown, true);
  else if (u.result === "updated" && u.target && u.target === u.installed) updateMessage("Панель обновлена до " + u.installed + ".");
  else if (u.result || u.available || u.id || !u.installed) updateMessage(updateUnknown, true);
  else if (u.checked) updateMessage("Установлена последняя версия.");
  else updateMessage();
}

function renderGuard() {
  const g = state.guard;
  const problem = guardProblem();
  const native = !!g?.bootEnabled;
  const active = !!g?.active && policyReady();
  const verified = active && !!g.bootActive && providerReady() && state.bootMismatch === false;
  const bootProblem = !!g?.bootError || native !== verified;
  $("boot-row").dataset.state = !g || bootProblem ? "error" : verified ? "on" : "off";
  $("boot-state").textContent = !g || bootProblem ? "Не подтверждена" : verified ? "Включена · KeeneticOS" : "Выключена";
  $("boot-toggle").setAttribute("aria-checked", String(verified));
  $("boot-toggle").hidden = !g || bootProblem;
  $("boot-note").textContent = !g ? ""
    : native && state.bootMismatch !== false ? "Не удалось подтвердить привязку защиты при загрузке. Проверьте политику и провайдера."
    : bootProblem ? g.bootError || "Проверьте настройки политики."
    : state.bootMismatch ? "Выход через провайдера уже запрещён в политике. Панель не управляет этим ограничением."
    : !providerReady() ? "Для защиты при загрузке нужно подтвердить политику и канал провайдера."
    : verified ? "Доступ через провайдера ограничен до запуска Entware. Чтобы выключить Kill Switch, сначала отключите защиту при загрузке."
    : g.active ? "Ограничивает выход в интернет до запуска Entware и при отказе накопителя."
    : "Сначала включите Kill Switch.";
  $("guard-disable").textContent = native ? "Отключить при загрузке" : "Отключить";
  $("guard-panel").dataset.state = problem ? "error" : g.active ? "on" : "off";
  $("guard-toggle").hidden = problem;
  $("guard-toggle").setAttribute("aria-checked", String(active));
  $("guard-problem").hidden = !problem;
  $("guard-retry").hidden = !!g;
  $("guard-repair").hidden = $("guard-disable").hidden = !g;
  if (!g) {
    $("guard-state").textContent = "Состояние не подтверждено";
    $("guard-error").textContent = "Проверьте статус Kill Switch перед сменой локации или возвратом из копии.";
  } else if (problem) {
    $("guard-state").textContent = active ? "Ошибка · правила IPv4 и IPv6 действуют" : "Ошибка · защита не подтверждена";
    const reason = !homeReady() ? "Проверьте параметры роутера."
      : g.error || (bootProblem ? "Проверьте защиту при загрузке." : "Состояние правил не соответствует настройке.");
    $("guard-error").textContent = reason + " Смена локации и возврат из копии временно недоступны.";
  } else {
    $("guard-state").textContent = g.active ? "Включён · IPv4 и IPv6" : policyReady() ? "Выключен" : "Нужна политика XKeen";
    $("guard-error").textContent = "";
  }
}

function renderControls() {
  const running = changeLocked();
  const locked = running || !homeReady();
  $("update-check").disabled = $("update-install").disabled = locked || !!busy;
  $("change-password").disabled = running || !!busy;
  if (running && passwordDialog.open) passwordDialog.close();
  $("probe-stop").disabled = !!state.update?.installing;
  const native = !!state.guard?.bootEnabled;
  $("renew").disabled = $("restore").disabled = running || guardProblem();
  $("change").disabled = $("refresh").disabled = $("import-form").querySelector(".primary").disabled = locked;
  $("probe").disabled = locked;
  $("guard-repair").disabled = !guardAllowed(true, native);
  $("guard-disable").disabled = !guardAllowed(false, native);
  $("guard-toggle").disabled = !guardAllowed(!state.guard?.active);
  $("boot-toggle").disabled = !guardAllowed(!native, true);
}

function renderProbe() {
  const p = state.probe;
  results = new Map(p.results.map(r => [r.id, r]));
  showExit($("current-exit"), state.parametersChanged ? null : results.get(state.current));
  showExit($("best-exit"), null);
  $("probe").hidden = p.running;
  $("probe-stop").hidden = !p.running;
  renderControls();
  $("measurement").hidden = !p.id;
  $("best").hidden = true;
  $("choose-best").onclick = null;
  setError("probe-error", p.error);
  if (!p.id) return;

  const time = new Date(p.finishedAt || p.startedAt).toLocaleString("ru-RU", {
    day: "numeric", month: "short", hour: "2-digit", minute: "2-digit",
  });
  const label = p.stopped ? "Остановлено" : p.running ? "Проверяем" : "Ответили";
  const count = p.running || p.stopped ? p.done : p.results.filter(r => r.status === "ok").length;
  $("probe-info").textContent = label + " " + count + " из " + p.total + " · " + time;
  const challenged = p.results.some(r => r.challenge && r.httpCode === 403);
  const unusual = p.results.some(r => r.status === "ok" && r.httpCode && r.httpCode !== 200);
  $("probe-detail").hidden = !unusual;
  $("probe-detail").textContent = challenged
    ? "HTTP 403 — ограничение Cloudflare. VPN передал ответ, проходить проверку не нужно."
    : "Код HTTP относится к ответу сайта. Если указано время, VPN передал ответ.";
  const progress = $("probe-progress");
  progress.hidden = !p.running;
  progress.max = p.total;
  progress.value = p.done;
  if (p.running) return;

  let best;
  for (const item of state.locations) {
    const ms = results.get(item.id)?.ms;
    if (!item.reason && ms && (!best || ms < results.get(best.id).ms)) best = item;
  }
  if (!best) {
    if (p.stopped && p.done) $("probe-info").textContent += " · Нет успешных замеров";
    return;
  }
  const current = state.active.includes(best.id);
  $("best").hidden = false;
  const partial = p.stopped || p.done < p.total;
  $("best-label").textContent = partial
    ? (current ? "Лучшая из проверенных уже выбрана" : "Лучшая из проверенных")
    : (current ? "Самая быстрая уже выбрана" : "Минимальная задержка");
  $("best-name").textContent = best.name;
  showExit($("best-exit"), results.get(best.id));
  $("best-time").textContent = formatProbe(results.get(best.id));
  $("choose-best").hidden = current || !state.configured;
  $("choose-best").disabled = changeLocked() || guardProblem();
  $("choose-best").onclick = () => ask(best);
}

function formatProbe(result) {
  const code = result.httpCode;
  return result.ms + " мс" + (code && code !== 200 ? " · HTTP " + code : "");
}

function renderList() {
  const term = normalize(search.value);
  const list = document.createDocumentFragment();
  const active = new Set(state.active);
  let count = 0;
  for (const item of orderedLocations()) {
    const r = results.get(item.id);
    const extra = r?.exitIp ? [r.exitIp, r.country, exitCountry(r.country), r.country === "US" ? "Соединённые Штаты" : ""] : [];
    if (term && !normalize([item.name, ...extra].join(" ")).includes(term)) continue;
    const current = active.has(item.id);
    const button = $("row").content.firstElementChild.cloneNode(true);
    const flag = item.name.match(/[🇦-🇿]{2}/u);
    if (flag) button.querySelector(".flag").textContent = flag[0];
    const name = flag ? item.name.replace(flag[0], "").trim() : item.name;
    button.querySelector("bdi").textContent = name || item.name;
    button.querySelector(".protocol").textContent = item.reason || protocol(item);
    if (state.probe.id) {
      const latency = button.querySelector(".latency");
      showExit(button.querySelector(".exit"), r);
      latency.hidden = false;
      latency.dataset.status = r?.status || "pending";
      const labels = { failed: "Нет ответа", unsupported: "Не поддерживается", error: "Ошибка проверки" };
      latency.textContent = r ? (r.status === "ok" ? formatProbe(r) : labels[r.status])
        : state.probe.running ? "В очереди" : "Не проверено";
    }
    if (state.parametersChanged && item.id === state.current) {
      button.classList.add("renewable");
      button.setAttribute("aria-current", "true");
      button.querySelector(".protocol").textContent = "Новые параметры · " + protocol(item);
    }
    if (current) {
      button.setAttribute("aria-current", "true");
      button.querySelector(".right use").setAttribute("href", "#i-check");
    }
    if (item.reason) {
      button.classList.add("unavailable");
      button.querySelector(".right use").setAttribute("href", "#i-alert");
    }
    button.disabled = changeLocked() || guardProblem() || current || !!item.reason || !state.configured;
    button.addEventListener("click", () => ask(item));
    list.append(button);
    count++;
  }
  $("list").replaceChildren(list);
  $("count").textContent = term ? count + " из " + state.locations.length : count;
  $("empty").hidden = count !== 0;
  $("clear").hidden = !search.value;
}

function display(next, reset = false) {
  const previous = state;
  // Another tab may already have signed in to the restarted service.
  // A full dashboard can then reveal a new build before the next poll.
  const before = previous?.update, u = next.update;
  if (before?.installed && u?.installed && before.installed !== u.installed) {
    reopenPanel();
    return false;
  }
  // Preserve the requested target across repeated reads. A disconnected
  // POST may leave a previous success record on the service.
  if (u && !u.installing && (before?.installing && !u.result && !u.unavailable ||
      u.result === "updated" && before?.target && u.target !== before.target)) {
    next.update = { installed: u.installed, target: before.target, error: updateUnknown };
  }
  state = next;
  const filled = state.locations.length > 0;
  const selected = state.locations.find(item => item.id === state.current);
  $("initial").hidden = $("login").hidden = true;
  $("dashboard").hidden = false;
  $("tools").hidden = $("catalog").hidden = !filled;
  $("refresh").hidden = !state.refreshable;
  $("restore").hidden = !state.backup;
  $("renew").hidden = !state.parametersChanged || !selected;
  $("cancel-import").hidden = !filled;
  $("import-title").textContent = filled ? "Заменить подписку" : "Добавить подписку";
  $("current-label").textContent = filled ? "Текущая локация" : "BlancVPN";
  let title = "Локации VPN";
  let details = "Добавьте подписку, чтобы выбирать сервер на роутере.";
  if (filled) {
    title = selected ? selected.name : "Сервер вне списка";
    details = selected ? protocol(selected) : "Xray использует другую конфигурацию.";
  }
  if (selected && state.parametersChanged) {
    details = "В подписке новые параметры. Роутер использует прежние. Замеры в списке относятся к новым.";
  }
  if (!state.configured) {
    title = "Конфигурация недоступна";
    details = "Проверьте настройки выхода VLESS в Xray. Переключение пока недоступно.";
  }
  $("current").textContent = title;
  $("current-details").textContent = details;
  if (reset) {
    search.value = "";
    sort.value = "feed";
  }
  if (reset || !previous || !!previous.locations.length !== filled) importForm(!filled);
  renderProfile();
  renderUpdate();
  renderGuard();
  renderProbe();
  renderList();
  return true;
}

function ask(item) {
  if (busy || changeLocked() || guardProblem()) return;
  pending = { action: item ? "apply" : "restore", id: item?.id, revision: state.revision };
  const renewing = item && item.id === state.current && state.parametersChanged;
  $("question").textContent = renewing ? "Применить новые параметры?" : item ? "Сменить локацию?" : "Вернуть настройки из копии?";
  showExit($("target-exit"), item ? results.get(item.id) : null);
  $("target").textContent = item ? item.name : "Роутер вернётся к настройкам до последнего переключения.";
  $("accept").textContent = renewing ? "Применить" : item ? "Переключить" : "Восстановить";
  dialog.showModal();
}

function askGuard(enabled, boot = false) {
  if (busy || !guardAllowed(enabled, boot)) return;
  const p = state.profile;
  const target = policyReady() && (enabled || boot || !state.guard.error)
    ? "Home " + p.address + "/" + p.prefix + " · " + p.bridge + "\n"
      + p.policyName + " (" + p.policy + ") · 0x" + p.mark + "\nIPv4 " + p.table4 + " · IPv6 " + p.table6
    : "Текущую привязку защиты подтвердить не удалось.";
  $("guard-target").textContent = target + (boot ? "\nПровайдер · " + p.wan : "");
  guardChange = { revision: state.revision, enabled, boot };
  const verb = enabled ? (guardProblem() ? "Восстановить" : "Включить") : "Отключить";
  $("guard-question").textContent = verb + (boot ? " защиту при загрузке?" : " Kill Switch?");
  $("guard-accept").textContent = verb;
  const info = (boot ? "boot" : "guard") + (enabled ? "-enable-info" : "-disable-info");
  for (const id of ["guard-enable-info","guard-disable-info","boot-enable-info","boot-disable-info"]) $(id).hidden = info !== id;
  guardDialog.setAttribute("aria-describedby", "guard-target " + info);
  $("guard-progress").textContent = boot ? "Проверяем политику и сохранение в KeeneticOS…" : "Проверяем правила IPv4 и IPv6…";
  guardDialog.showModal();
}

function loading(action, value) {
  busy = value && { action };
  const button = action === "login" ? $("login-form").querySelector(".primary")
    : ownerFields[action] ? $(action + "-submit")
    : action === "import" ? $("import-form").querySelector(".primary")
    : action === "update/check" ? $("update-check") : action === "update/install" ? $("update-install")
    : action === "probe/stop" ? $("probe-stop") : $(action);
  const buttons = action === "state" ? [$("profile-refresh"), $("guard-retry"), $("password-submit")] : [button];
  for (const control of buttons) {
    if (!control) continue;
    control.classList.toggle("busy", value);
    if (control.tagName === "BUTTON") control.disabled = value;
  }
  if (ownerFields[action]) {
    $(action + "-form").setAttribute("aria-busy", String(value));
    for (const id of ownerFields[action]) {
      $(id).readOnly = $("show-" + id).disabled = value;
      if (value) reveal(id, false);
    }
    if (action === "password") $("password-cancel").disabled = value;
  }
  if (value && state) $("change-password").disabled = $("update-check").disabled = $("update-install").disabled = true;
  if (!value && state) renderControls();
  if (value && action === "update/check") updateMessage("Проверяем обновления на GitHub…", false, true);
  if (value && action === "update/install") updateMessage("Запускаем установку…", false, true);
  $("dashboard").setAttribute("aria-busy", String(value));
  $("login-form").setAttribute("aria-busy", String(value));
  if (action === "apply" || action === "restore") {
    dialog.querySelector(".actions").hidden = value;
    $("progress").hidden = !value;
  }
  if (action === "guard" || action === "boot") {
    guardDialog.querySelector(".actions").hidden = value;
    $("guard-progress").hidden = !value;
  }
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (!state || busy || document.hidden) return;
  if (state.update?.installing) {
    if (readingUpdate) return;
    if (Date.now() >= updateDeadline) renderUpdate();
    else pollTimer = setTimeout(pollUpdate, 2500);
  } else if (state.probe.running) pollTimer = setTimeout(pollProbe, 1000);
}

function reopenPanel() {
  signedOut("Войдите снова, чтобы проверить результат обновления.");
  // Load all client assets from the returned service, including the login form.
  window.location.reload();
}

async function pollUpdate() {
  const view = state;
  if (!view?.update?.installing || busy || readingUpdate || document.hidden) return;
  if (Date.now() >= updateDeadline) {
    renderUpdate();
    return;
  }
  readingUpdate = true;
  try {
    const u = await request("update");
    if (state !== view || busy) return;
    if (!u?.installed || typeof u.installing !== "boolean") {
      updateDeadline = Date.now();
      return;
    }
    if (u.installing && u.installed === view.update.installed) {
      state.update = u;
      renderUpdate();
      return;
    }
    display({ ...view, update: u });
  } catch (error) {
    if (state !== view || busy) return;
    if (error.status === 401) reopenPanel();
    else if (error.status !== 423) updateMessage("Панель временно недоступна. Ждём подключения…", false, true);
  } finally {
    readingUpdate = false;
    if (state?.update?.installing) schedulePoll();
  }
}

async function pollProbe() {
  const view = state;
  try {
    const p = await request("probe");
    // A stop, logout or dashboard update may have overtaken this request.
    if (state !== view || busy) return;
    if (p.id !== view.probe.id) {
      synchronize();
      return;
    }
    setError("probe-error");
    if (view.probe.done !== p.done || !p.running) {
      state.probe = p;
      renderProbe();
      renderList();
    }
  } catch (error) {
    if (state !== view || busy) return;
    if (error.status === 401) signedOut(error.message);
    else if (error.status !== 423) setError("probe-error", "Нет ответа от панели. Повторяем запрос…");
  } finally {
    if (state === view) schedulePoll();
  }
}

function synchronize() {
  if (busy) syncPending = true;
  else if (state?.update?.installing) schedulePoll();
  else if (state) run("state");
}

const success = {
  apply: "Локация изменена. XKeen перезапущен.",
  restore: "Настройки из резервной копии восстановлены.",
  import: "Локации загружены. Настройки VPN сохранены без изменений.",
  refresh: "Список обновлён. Настройки VPN сохранены без изменений.",
};

// Tabs notified at the same time can contend for the panel lock.
function retryState(attempt) {
  retryTimer = setTimeout(() => run("state", undefined, attempt + 1), 200 * 2 ** attempt);
}

async function run(action, data, attempt = 0) {
  if (busy) return;
  const revision = state?.revision;
  const updating = action === "update/check" || action === "update/install";
  const target = state?.update?.available;
  const renewing = action === "apply" && state?.parametersChanged && data?.id === state.current;
  clearTimeout(pollTimer);
  clearTimeout(retryTimer);
  notice();
  setError("login-error");
  setError("import-error");
  loading(action, true);
  const task = busy;
  try {
    const result = await request(action, data, target);
    if (busy !== task) return;
    if (ownerFields[action]) {
      passwordSaved(action === "setup");
      updates?.postMessage("password-saved");
      return;
    }
    if (action !== "state" && action !== "login") updates?.postMessage("changed");
    if (action === "logout") {
      signedOut();
      return;
    }
    if (!display(result, ["import", "refresh", "login"].includes(action))) return;
    if (success[action]) {
      notice(result.unchanged ? "Эта локация уже выбрана. Настройки не изменились." : renewing ? "Параметры обновлены. Локация сохранена." : success[action]);
      window.scrollTo(0, 0);
    }
  } catch (error) {
    if (busy !== task) return;
    let message = error.status ? error.message : "Нет ответа от панели. Проверьте подключение к домашней сети и обновите страницу.";
    if (error.status === 401 && action !== "login") {
      if (state?.update?.installing && action !== "logout") reopenPanel();
      else signedOut(action === "state" && !state ? "" : message, action === "state" && error.setupRequired);
      return;
    }
    if (ownerFields[action]) {
      if (action === "setup" && error.status === 409) {
        signedOut(message);
        return;
      }
      const proof = $(ownerFields[action][0]);
      if (error.status === 403) proof.value = "";
      if (!error.status) message = "Не удалось подтвердить сохранение пароля. Обновите страницу и проверьте вход с новым паролем.";
      ownerError(action, message, error.status === 403 ? proof : null);
      return;
    }
    if (action === "update/install" && !error.status) {
      display({ ...state, update: { installed: state.update.installed, installing: true, target } });
      updateMessage("Связь прервалась. Проверяем, началась ли установка…", false, true);
      updates?.postMessage("changed");
      return;
    }
    if (updating) {
      state.update = { installed: state.update.installed, checked: false, installing: false };
      renderUpdate();
    }
    // A write may already have taken effect, including in another tab.
    // Discard the previous guard reading until a fresh dashboard arrives.
    const uncertainWrite = ["guard", "boot", "apply", "restore"].includes(action)
      && (!error.status || error.status === 422 || error.status >= 500);
    const refresh = action !== "state" && (uncertainWrite || [409, 422, 423].includes(error.status));
    if (state?.guard && (action === "state" || refresh)) display({ ...state, guard: null, profile: null, homeError: "", emergencyOff: false });
    if (uncertainWrite) updates?.postMessage("changed");
    if (action === "state" && error.status === 423 && attempt < 3) {
      retryState(attempt);
      return;
    }
    if (!state) {
      signedOut(message);
      return;
    }
    // Reload the live view after a conflict or a failed restart. Never retry a write.
    if (refresh) {
      try {
        const next = await request("state");
        if (busy !== task || !display(next)) return;
        if (!uncertainWrite && revision !== state.revision) updates?.postMessage("changed");
      } catch (refreshError) {
        if (busy !== task) return;
        if (refreshError.status === 401) { signedOut(refreshError.message); return; }
        if (refreshError.status === 423) retryState(0);
        else message += " Проверьте статус Kill Switch ещё раз.";
      }
    }
    if (updating) {
      if (!state.update?.installing) updateMessage(message, true);
    } else if (action === "import" && !$("import-form").hidden) {
      setError("import-error", message);
    } else {
      notice(message, true);
      window.scrollTo(0, 0);
    }
  } finally {
    if (busy !== task) return;
    loading(action, false);
    if (action !== "state" || revision !== state?.revision || !state?.guard || state.update?.installing) {
      if (dialog.open) dialog.close();
      if (guardDialog.open) guardDialog.close();
    }
    schedulePoll();
    if (syncPending) {
      syncPending = false;
      synchronize();
    }
  }
}

for (const id of ["password", ...ownerFields.setup, ...ownerFields.password]) {
  const button = $("show-" + id);
  button.dataset.subject = button.getAttribute("aria-label").replace(/^Показать /, "");
  button.onclick = () => reveal(id, $(id).type === "password");
}
for (const action of Object.keys(ownerFields)) {
  const form = $(action + "-form");
  form.oninput = () => clearOwnerForm(action);
  form.onsubmit = event => {
    event.preventDefault();
    submitOwner(action);
  };
}
$("copy-command").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("setup-command").textContent);
    setError("copy-status", "Команда скопирована.");
  } catch {
    setError("copy-status", "Выделите команду и скопируйте её вручную.");
  }
};
$("change-password").onclick = () => {
  if (busy || !state || changeLocked() || passwordDialog.open) return;
  passwordDialog.showModal();
  $("current-password").focus();
};
$("password-cancel").onclick = () => { if (busy?.action !== "password") passwordDialog.close(); };
passwordDialog.oncancel = event => { if (busy?.action === "password") event.preventDefault(); };
passwordDialog.onclose = () => clearOwnerForm("password", true);
$("login-form").onsubmit = event => {
  event.preventDefault();
  if (busy || $("login-form").hidden || $("login").hidden) return;
  const value = password.value;
  password.value = "";
  reveal("password", false);
  run("login", { password: value });
};
$("logout").onclick = () => run("logout", {});
$("dismiss").onclick = () => notice();
$("change").onclick = () => { if (!busy && !$("change").disabled) importForm($("import-form").hidden); };
$("cancel-import").onclick = () => { if (!busy) importForm(false); };
$("import-form").onsubmit = event => {
  event.preventDefault();
  if (busy || changeLocked() || !homeReady()) return;
  const value = source.value;
  source.value = "";
  run("import", { revision: state.revision, source: value });
};
$("refresh").onclick = () => { if (!$("refresh").disabled) run("refresh", { revision: state.revision }); };
$("renew").onclick = () => {
  const loc = state.locations.find(item => item.id === state.current);
  if (loc && state.parametersChanged) ask(loc);
};
$("restore").onclick = () => ask(null);
$("update-check").onclick = () => {
  if (!busy && !$("update-check").disabled) run("update/check", { revision: state.revision });
};
$("update-install").onclick = () => {
  const u = state?.update;
  if (busy || !hasOffer(u) || changeLocked() || !homeReady()) return;
  updateOffer = { id: u.id, revision: state.revision, available: u.available };
  $("update-target").textContent = u.installed + " → " + u.available;
  updateDialog.showModal();
};
$("update-cancel").onclick = () => updateDialog.close();
updateDialog.onclose = () => { updateOffer = null; $("update-target").textContent = ""; };
$("update-accept").onclick = () => {
  if (busy || !updateDialog.open || !updateOffer || !hasOffer(state?.update) || changeLocked() || !homeReady()) return;
  const { id, revision, available } = updateOffer;
  updateDialog.close();
  if (id === state.update.id && revision === state.revision && available === state.update.available) {
    run("update/install", { id, revision, confirm: true });
  }
};
$("update-retry").onclick = () => {
  if (busy || !state?.update?.installing || $("update-retry").hidden) return;
  updateDeadline = Date.now() + updateWait;
  renderUpdate();
  pollUpdate();
};
$("guard-toggle").onclick = () => askGuard(!state.guard?.active);
$("profile-refresh").onclick = $("guard-retry").onclick = () => run("state");
$("boot-toggle").onclick = () => askGuard(!state.guard?.bootEnabled, true);
$("guard-repair").onclick = () => askGuard(true, !!state.guard?.bootEnabled);
$("guard-disable").onclick = () => askGuard(false, !!state.guard?.bootEnabled);
$("guard-cancel").onclick = () => guardDialog.close();
guardDialog.oncancel = event => { if (busy) event.preventDefault(); };
guardDialog.onclose = () => { guardChange = null; $("guard-target").textContent = ""; };
$("guard-accept").onclick = () => {
  if (guardChange && guardChange.revision === state?.revision && guardAllowed(guardChange.enabled, guardChange.boot)) {
    const { boot, revision, enabled } = guardChange;
    run(boot ? "boot" : "guard", { revision, enabled, confirm: true });
  }
};
$("cancel").onclick = () => dialog.close();
dialog.oncancel = event => { if (busy) event.preventDefault(); };
dialog.onclose = () => { pending = null; showExit($("target-exit"), null); };
$("accept").onclick = () => {
  if (!pending || pending.revision !== state?.revision || changeLocked() || guardProblem()) return;
  const { action, revision, id } = pending;
  run(action, { revision, id });
};
// Both actions occupy the same spot. A fast response can swap buttons
// before a second click arrives.
let nextProbeClick = 0;
$("probe").onclick = $("probe-stop").onclick = event => {
  const now = performance.now();
  if (busy || now < nextProbeClick || event.currentTarget.hidden || event.currentTarget.disabled) return;
  nextProbeClick = now + 450;
  run(state.probe.running ? "probe/stop" : "probe", { revision: state.revision });
};
sort.onchange = renderList;
search.oninput = renderList;
$("reset").onclick = $("clear").onclick = () => {
  search.value = "";
  renderList();
  search.focus();
};
if (updates) updates.onmessage = event => {
  if (event?.data !== "password-saved") return synchronize();
  // An earlier dashboard read must not restore a session revoked in another tab.
  if (busy) loading(busy.action, false);
  syncPending = false;
  passwordSaved(!$("setup-form").hidden);
};
document.addEventListener("visibilitychange", () => {
  if (document.hidden) clearTimeout(pollTimer);
  else synchronize();
});
window.addEventListener("pagehide", clearCredentials);
window.addEventListener("pageshow", event => {
  if (!event.persisted) return;
  if (!state) run("state");
  else synchronize();
});
run("state");
