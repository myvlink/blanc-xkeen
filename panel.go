package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

//go:embed web/*
var assets embed.FS

const sessionCookie = "blanc_session"

type failures struct {
	count int
	until time.Time
}

type probeStatus struct {
	ID         string        `json:"id"`
	Running    bool          `json:"running"`
	Stopped    bool          `json:"stopped"`
	Total      int           `json:"total"`
	Done       int           `json:"done"`
	StartedAt  *time.Time    `json:"startedAt,omitempty"`
	FinishedAt *time.Time    `json:"finishedAt,omitempty"`
	Results    []ProbeResult `json:"results"`
	Error      string        `json:"error,omitempty"`
}

type probeJob struct {
	mu     sync.Mutex
	status probeStatus
	cancel context.CancelFunc
	done   chan struct{}
}

type panel struct {
	host, origin string
	lan          netip.Prefix
	home         routerProfile
	config       *ConfigManager
	updates      panelUpdates
	fetch        func(context.Context, string) ([]Location, error)
	measure      func(context.Context, []Location, func(ProbeResult)) error

	// checking serializes expensive credential checks without blocking
	// authorized users on an unrelated login. auth protects sessions.
	checking    sync.Mutex
	failed      map[netip.Addr]failures
	auth        sync.Mutex
	sessions    map[string]time.Time
	panelAccess // replace under both checking and auth

	operation          sync.Mutex
	generation, source string
	locations          []Location
	bindings           locationBindings
	job                *probeJob
	closing            bool
}

func newPanel(config *ConfigManager, profile routerProfile) (*panel, error) {
	lan, err := profile.network()
	if err != nil || !bridgeID.MatchString(profile.Bridge) {
		return nil, errHome
	}
	host := profile.host()
	if err := os.MkdirAll(config.StateDir, 0700); err != nil {
		return nil, err
	}
	if !trustedDir(config.StateDir, false) || os.Chmod(config.StateDir, 0700) != nil {
		return nil, errors.New("недоступен каталог панели")
	}
	access, err := loadPanelAccess(config.StateDir, true)
	if err != nil {
		return nil, err
	}
	app := &panel{
		host: host, origin: "https://" + host, panelAccess: access,
		lan: lan, home: profile,
		config: config, fetch: fetchFeed, measure: runProbes, updates: newPanelUpdater(profile),
		sessions: make(map[string]time.Time), failed: make(map[netip.Addr]failures),
		generation: randomToken(), locations: []Location{},
	}
	if err := app.loadLocations(); err != nil {
		return nil, err
	}
	return app, nil
}

func fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (p *panel) authorize(w http.ResponseWriter, path, token string) bool {
	p.auth.Lock()
	authorized := time.Now().Before(p.sessions[token])
	pending := p.setupCode != ""
	p.auth.Unlock()
	if path == "/api/setup" {
		if !pending {
			fail(w, 409, "Пароль панели уже задан. Войдите в панель.")
		}
		return pending
	}
	if authorized {
		return true
	}
	if path == "/api/state" && pending {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(401)
		json.NewEncoder(w).Encode(map[string]any{"error": "Создайте пароль панели.", "setupRequired": true})
	} else {
		fail(w, 401, "Войдите в панель заново.")
	}
	return false
}

// On success the caller owns operation. Verify a login first so an expensive
// hash never blocks dashboard access. Keep checking until the non-blocking
// handoff to operation, preventing rotation between verification and login.
func (p *panel) beginOperation(w http.ResponseWriter, addr netip.Addr, path string, cmd *command) bool {
	if path == "/api/login" {
		if !p.checking.TryLock() {
			fail(w, 423, "Панель проверяет данные доступа. Повторите попытку.")
			return false
		}
		defer p.checking.Unlock()
		if !p.verifyOwner(w, addr, path, cmd.Password) {
			return false
		}
	}
	if !p.operation.TryLock() {
		fail(w, 423, "Панель выполняет другую операцию. Дождитесь её завершения.")
		return false
	}
	return true
}

func (p *panel) startSession(w http.ResponseWriter, cookie *http.Cookie) {
	p.auth.Lock()
	defer p.auth.Unlock()
	now := time.Now()
	delete(p.sessions, cookie.Value)
	var oldest string
	for token, expires := range p.sessions {
		if !now.Before(expires) {
			delete(p.sessions, token)
			continue
		}
		if oldest == "" || expires.Before(p.sessions[oldest]) {
			oldest = token
		}
	}
	if len(p.sessions) >= 16 {
		delete(p.sessions, oldest)
	}
	cookie.Value = randomToken()
	p.sessions[cookie.Value] = now.Add(12 * time.Hour)
	http.SetCookie(w, cookie)
}

func clearCookie(w http.ResponseWriter, cookie *http.Cookie) {
	cookie.Value = ""
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
	w.WriteHeader(http.StatusNoContent)
}

type command struct {
	newPassword, confirmPassword string
	Enabled                      *bool  `json:"enabled"`
	Confirm                      bool   `json:"confirm"`
	Password                     string `json:"password"`
	ID                           string `json:"id"`
	Revision                     string `json:"revision"`
	Source                       string `json:"source"`
}

// configFields already validated JSON syntax. encoding/json silently replaces
// lone UTF-16 surrogates with U+FFFD. Reject that lossy conversion, but keep
// literal U+FFFD and valid escaped supplementary characters unchanged.
func passwordString(raw []byte, out *string) bool {
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, out) != nil {
		return false
	}
	if !strings.ContainsRune(*out, utf8.RuneError) {
		return true
	}
	for {
		i := bytes.IndexByte(raw, '\\')
		if i < 0 {
			return true
		}
		if raw[i+1] != 'u' {
			raw = raw[i+2:]
			continue
		}
		first, _ := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		raw = raw[i+6:]
		if !utf16.IsSurrogate(rune(first)) {
			continue
		}
		if !bytes.HasPrefix(raw, []byte(`\u`)) {
			return false
		}
		second, _ := strconv.ParseUint(string(raw[2:6]), 16, 16)
		if utf16.DecodeRune(rune(first), rune(second)) == utf8.RuneError {
			return false
		}
		raw = raw[6:]
	}
}

// Password endpoints accept only the exact set of string fields. Keep the
// new fields out of the generic decoder used for other panel operations.
func passwordCommand(raw []byte, path string) *command {
	if !utf8.Valid(raw) {
		return nil
	}
	fields := configFields(raw)
	var cmd command
	required := map[string]*string{"password": &cmd.Password}
	if path != "/api/login" {
		proof := "currentPassword"
		if path == "/api/setup" {
			proof = "code"
		}
		required = map[string]*string{proof: &cmd.Password, "newPassword": &cmd.newPassword, "confirmPassword": &cmd.confirmPassword}
	}
	if len(fields) != len(required) {
		return nil
	}
	for key, out := range required {
		field := fields[strings.ToLower(key)]
		if field.name != key || !passwordString(field.raw, out) {
			return nil
		}
	}
	return &cmd
}

func readCommand(w http.ResponseWriter, r *http.Request) *command {
	content, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || content != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		fail(w, 415, "Нужен запрос в формате JSON.")
		return nil
	}
	limit := int64(4096)
	if r.URL.Path == "/api/password" || r.URL.Path == "/api/setup" {
		limit = 5120 // Three 128-character values, even with JSON surrogate pairs.
	} else if r.URL.Path == "/api/import" {
		limit = maxFeedBytes + (128 << 10)
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	var cmd *command
	var err error
	var required []string
	switch r.URL.Path {
	case "/api/guard", "/api/boot":
		required = []string{"revision", "enabled", "confirm"}
	case "/api/update/check":
		required = []string{"revision"}
	case "/api/update/install":
		required = []string{"revision", "id", "confirm"}
	}
	if r.URL.Path == "/api/login" || r.URL.Path == "/api/setup" || r.URL.Path == "/api/password" {
		var raw []byte
		raw, err = io.ReadAll(body)
		if err == nil {
			if cmd = passwordCommand(raw, r.URL.Path); cmd != nil {
				return cmd
			}
		}
	} else if required != nil {
		// Require exact names and reject duplicate keys, including confirm.
		var raw []byte
		raw, err = io.ReadAll(body)
		if err == nil {
			fields := configFields(raw)
			valid := len(fields) == len(required)
			for _, key := range required {
				valid = valid && fields[key].name == key
			}
			if valid && json.Unmarshal(raw, &cmd) == nil && cmd.Revision != "" {
				if r.URL.Path != "/api/update/install" || cmd.ID != "" && cmd.Confirm {
					return cmd
				}
			}
		}
	} else {
		decoder := json.NewDecoder(body)
		decoder.DisallowUnknownFields()
		err = decoder.Decode(&cmd)
		if err == nil && cmd != nil {
			if err = decoder.Decode(new(any)); err == io.EOF && len(cmd.Source) <= maxFeedBytes {
				return cmd
			}
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) || cmd != nil && len(cmd.Source) > maxFeedBytes {
		if r.URL.Path == "/api/import" {
			fail(w, 413, "Слишком много данных. Максимальный размер подписки — 2 МиБ.")
		} else {
			fail(w, 413, "Слишком большой запрос.")
		}
	} else {
		fail(w, 400, "Проверьте формат запроса.")
	}
	return nil
}

func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	origins := r.Header.Values("Origin")
	if err != nil || !p.lan.Contains(peer.Addr()) || r.Host != p.host || r.TLS == nil && strings.HasPrefix(p.origin, "https://") ||
		len(origins) > 1 || len(origins) == 1 && origins[0] != p.origin || r.Method == http.MethodPost && len(origins) != 1 {
		fail(w, 403, "Запрос отклонён. Откройте панель в домашней сети.")
		return
	}
	path := r.URL.Path
	switch path {
	case "/", "/app.js", "/style.css", "/alps.svg", "/mark.svg":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fail(w, 405, "Недопустимый метод.")
			return
		}
		if path == "/" {
			path = "/index.html"
		}
		data, err := assets.ReadFile("web" + path)
		if err != nil {
			fail(w, 404, "Файл не найден.")
			return
		}
		contentType := map[string]string{"/index.html": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8", "/style.css": "text/css; charset=utf-8"}[path]
		if contentType == "" {
			contentType = "image/svg+xml"
		}
		h.Set("Content-Type", contentType)
		if r.Method == http.MethodGet {
			w.Write(data)
		}
		return
	case "/api/state", "/api/update":
		if r.Method != http.MethodGet {
			fail(w, 405, "Нужен запрос GET.")
			return
		}
	case "/api/probe":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			fail(w, 405, "Нужен запрос GET или POST.")
			return
		}
	case "/api/login", "/api/setup", "/api/password", "/api/logout", "/api/guard", "/api/boot", "/api/import", "/api/refresh", "/api/apply", "/api/restore", "/api/probe/stop",
		"/api/update/check", "/api/update/install":
		if r.Method != http.MethodPost {
			fail(w, 405, "Нужен запрос POST.")
			return
		}
	default:
		fail(w, 404, "Страница не найдена.")
		return
	}

	cookie := &http.Cookie{Name: sessionCookie, Path: "/api/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode}
	if existing, err := r.Cookie(sessionCookie); err == nil {
		cookie.Value = existing.Value
	}
	if path != "/api/login" && !p.authorize(w, path, cookie.Value) {
		return
	}
	if (strings.HasPrefix(path, "/api/update") || path == "/api/login" || path == "/api/password" || path == "/api/setup") && r.URL.RawQuery != "" {
		fail(w, 400, "Проверьте формат запроса.")
		return
	}
	var cmd *command
	if r.Method == http.MethodPost {
		cmd = readCommand(w, r)
		if cmd == nil {
			return
		}
	}
	if path == "/api/logout" {
		p.auth.Lock()
		delete(p.sessions, cookie.Value)
		p.auth.Unlock()
		clearCookie(w, cookie)
		return
	}
	if !p.beginOperation(w, peer.Addr(), path, cmd) {
		return
	}
	if path == "/api/login" {
		p.startSession(w, cookie)
	} else if !p.authorize(w, path, cookie.Value) {
		// Authorization can expire or be revoked while the body is arriving.
		p.operation.Unlock()
		return
	}
	if path == "/api/setup" || path == "/api/password" {
		p.changePassword(w, peer.Addr(), path, cmd, cookie)
		p.operation.Unlock()
		return
	}
	if path == "/api/update" || path == "/api/probe" && r.Method == http.MethodGet {
		var snapshot any
		if path == "/api/update" {
			snapshot = p.updates.State("")
		} else {
			snapshot = p.probeSnapshot()
		}
		p.operation.Unlock()
		h.Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(snapshot)
		return
	}
	state, status, err := p.handle(r.Context(), strings.TrimPrefix(path, "/api/"), cmd)
	p.operation.Unlock()
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	h.Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(state)
}

// The operation lock protects the job pointer and subscription. A worker only
// needs its own lock, so a stop can wait for Xray without blocking its exit.
func (p *panel) probeSnapshot() probeStatus {
	j := p.job
	if j == nil {
		return probeStatus{Results: []ProbeResult{}}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.status
	s.Results = slices.Clone(s.Results)
	return s
}

func (p *panel) startProbe() {
	// The request ends once the job starts. Only stop and shutdown cancel it.
	ctx, cancel := context.WithCancel(context.Background())
	locations, measure := p.locations, p.measure
	now := time.Now()
	j := &probeJob{
		cancel: cancel, done: make(chan struct{}),
		status: probeStatus{ID: randomToken(), Running: true, StartedAt: &now, Total: len(locations), Results: []ProbeResult{}},
	}
	p.job = j
	go func() {
		defer close(j.done)
		defer cancel()
		remaining := make(map[string]bool, len(locations))
		for _, loc := range locations {
			remaining[loc.ID] = true
		}
		err := measure(ctx, locations, func(r ProbeResult) {
			j.mu.Lock()
			defer j.mu.Unlock()
			if ctx.Err() != nil || !remaining[r.ID] {
				return
			}
			switch r.Status {
			case "ok":
				if r.MS <= 0 {
					return
				}
			case "failed", "unsupported", "error":
				r.MS = 0
			default:
				return
			}
			delete(remaining, r.ID)
			j.status.Results = append(j.status.Results, r)
			j.status.Done++
		})
		j.mu.Lock()
		defer j.mu.Unlock()
		finished := time.Now()
		j.status.FinishedAt = &finished
		j.status.Running = false
		j.status.Stopped = ctx.Err() != nil
		if err != nil && !j.status.Stopped {
			switch err {
			case errProbeStart, errProbeStopped, errProbeConfig:
				j.status.Error = err.Error()
			default:
				j.status.Error = "Не удалось завершить проверку. Повторите попытку."
			}
		}
	}()
}

func (j *probeJob) stop() {
	if j != nil {
		j.cancel()
		<-j.done
	}
}

func (view dashboard) targetError(boot bool) error {
	profile := view.Profile
	if profile.PolicyError != "" || !profile.guardBinding().valid() {
		return errPolicyBinding
	}
	if boot && view.BootMismatch {
		return errBootBinding
	}
	if boot && (profile.WANError != "" || !providerID.MatchString(profile.WAN) || len(profile.WAN) > 64) {
		return errWANBinding
	}
	return nil
}

// Never forward command output, filenames or arbitrary runtime errors.
func (view dashboard) changeFailure(err, fallback error) (dashboard, int, error) {
	switch err {
	case errGuardChanged:
		return view, 409, err
	case errGuardState, errGuardDamaged, errGuardBusy, errGuardRCI, errGuardBinding,
		errGuardSets, errGuardOrphan, errGuardConflict, errGuardRules, errBootFirst,
		errBootConfig, errBootDirty, errBootState, errBootSave, errBootRoute, errBootDirect,
		errBootLocal, errBootNeedsGuard, errBootBinding, errBootTPROXY, errProxyMark,
		errRCIUnavailable, errRCIInvalid, errHome, errHomeBridge, errHomeOverlap,
		errPolicyName, errPolicyBinding, errWANBinding, errWANDefault:
		return view, 422, err
	}
	return view, 422, fallback
}

func (view dashboard) updateFailure(err error) (dashboard, int, error) {
	switch err {
	case errUpdateOffer:
		return view, 409, err
	case errUpdateBusy:
		return view, 423, err
	case errReleaseRateLimit:
		return view, 429, err
	case errReleaseUnavailable:
		return view, 502, err
	case errReleaseInvalid, errReleaseSignature, errUpdateLocal:
		return view, 422, err
	case errUpdateState, errUpdateLaunch, errReleaseSave:
		return view, 503, err
	}
	return view, 503, errors.New("Не удалось выполнить обновление панели. Повторите проверку.")
}

func (p *panel) handle(ctx context.Context, action string, cmd *command) (dashboard, int, error) {
	if action != "state" && action != "login" && p.updates.Busy() {
		return dashboard{}, 423, errUpdateBusy
	}
	view := p.view()
	if action == "state" || action == "login" {
		return view, 200, nil
	}
	if cmd.Revision != view.Revision {
		return view, 409, errors.New("Данные изменились. Проверьте состояние панели и повторите действие.")
	}
	if action == "probe/stop" {
		p.job.stop()
		view.Probe = p.probeSnapshot()
		return view, 200, nil
	}
	if view.Probe.Running {
		return view, 423, errors.New("Идёт проверка локаций. Остановите её или дождитесь завершения.")
	}
	// A changed listener binding is read-only. With RCI offline, an explicit
	// removal of the saved ordinary filters remains possible. Guard verifies
	// ownership of both families and never disables a native restriction here.
	offlineRemoval := view.EmergencyOff && action == "guard" && cmd.Enabled != nil && !*cmd.Enabled
	if view.HomeError != "" && !offlineRemoval {
		return view, 422, errors.New(view.HomeError)
	}
	switch action {
	case "update/check", "update/install":
		if p.closing {
			return view, 503, errors.New("Панель завершает работу.")
		}
		status := 200
		var err error
		if action == "update/check" {
			err = p.updates.Check(ctx, view.Revision)
		} else {
			status = 202
			err = p.updates.Start(cmd.ID, view.Revision)
		}
		if err != nil {
			return view.updateFailure(err)
		}
		view.Update = p.updates.State(view.Revision)
		return view, status, nil
	case "boot":
		if cmd.Enabled == nil || !cmd.Confirm {
			return view, 400, errors.New("Подтвердите изменение политики KeeneticOS.")
		}
		if !view.Guard.Enabled || !view.Guard.BootEnabled && (!view.Guard.Active || view.Guard.Error != "") {
			return view, 422, errBootNeedsGuard
		}
		if err := view.targetError(true); err != nil {
			return view, 422, err
		}
		p.generation = randomToken()
		if err := p.config.Guard.SetBootFor(*cmd.Enabled, view.Profile); err != nil {
			return view.changeFailure(err, errBootState)
		}
		updated := p.view()
		if updated.Profile != view.Profile {
			return updated, 409, errGuardChanged
		}
		if !updated.Guard.Active || !updated.Guard.Enabled || updated.Guard.BootEnabled != *cmd.Enabled || updated.Guard.BootActive != *cmd.Enabled || updated.Guard.BootError != "" || updated.Guard.Error != "" {
			return updated, 422, errBootState
		}
		return updated, 200, nil
	case "guard":
		if cmd.Enabled != nil && !*cmd.Enabled && view.Guard.BootEnabled {
			return view, 422, errBootFirst
		}
		if cmd.Enabled == nil || !cmd.Confirm {
			return view, 400, errors.New("Подтвердите изменение Kill Switch.")
		}
		if *cmd.Enabled {
			if err := view.targetError(view.Guard.BootEnabled); err != nil {
				return view, 422, err
			}
		}
		// A failed operation can leave a saved intent or one family changed.
		// Invalidate old confirmations even when the request must be retried.
		p.generation = randomToken()
		if err := p.config.Guard.SetFor(*cmd.Enabled, view.Profile); err != nil {
			return view.changeFailure(err, errors.New("Не удалось изменить Kill Switch. Проверьте состояние защиты."))
		}
		updated := p.view()
		if updated.Profile != view.Profile {
			return updated, 409, errGuardChanged
		}
		if updated.Guard.Error != "" || updated.Guard.BootError != "" || updated.Guard.Active != *cmd.Enabled || updated.Guard.Enabled != *cmd.Enabled {
			return updated, 422, errors.New("Не удалось подтвердить новое состояние Kill Switch.")
		}
		return updated, 200, nil
	case "probe":
		if p.closing {
			return view, 503, errors.New("Панель завершает работу.")
		}
		if len(p.locations) == 0 {
			return view, 400, errors.New("Сначала добавьте подписку.")
		}
		p.startProbe()
	case "import", "refresh":
		source := cmd.Source
		if action == "refresh" {
			if p.source == "" {
				return view, 400, errors.New("Чтобы обновить список, вставьте данные подписки заново.")
			}
			source = p.source
		}
		if err := p.importLocations(ctx, source); err != nil {
			return view, 400, err
		}
		p.job = nil
	case "apply", "restore":
		var selected *Location
		if action == "apply" {
			for i := range p.locations {
				if p.locations[i].ID == cmd.ID {
					selected = &p.locations[i]
					break
				}
			}
			if selected == nil || selected.Reason != "" || len(selected.Outbound) == 0 {
				return view, 400, errors.New("Выберите доступную локацию.")
			}
			if !view.Configured {
				return view, 422, errors.New("Проверьте активный выход VLESS в конфигурации Xray.")
			}
			if slices.Contains(view.Active, selected.ID) {
				view.Unchanged = true
				return view, 200, nil
			}
		} else if !view.Backup {
			return view, 400, errors.New("Для этой конфигурации нет резервной копии.")
		}
		config, err := p.config.forChange(view.protectionSnapshot)
		if err != nil {
			return view, 422, err
		}
		if selected != nil {
			err = config.Apply(selected.Outbound)
		} else {
			err = config.Restore()
		}
		if err != nil {
			return view, 422, err
		}
	}
	p.generation = randomToken()
	return p.view(), 200, nil
}
