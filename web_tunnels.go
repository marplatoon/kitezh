package main

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type webTunnel struct {
	Local     string `json:"local"`
	Target    string `json:"target"`
	Key       string `json:"key"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	State     string `json:"state"`
	StateText string `json:"stateText"`
	Hops      int    `json:"hops"`
	Pool      int    `json:"pool"`
	Running   bool   `json:"running"`
	Uptime    int64  `json:"uptime"`
	Chains    int    `json:"chains"`
	Conns     int64  `json:"conns"`
	Active    int64  `json:"active"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
	Built     int64  `json:"built"`
	Fails     int64  `json:"fails"`
	LastErr   string `json:"lastErr"`
}

func (w *webServer) cfgsLocked() []tunnelCfg {
	list := append([]tunnelCfg(nil), w.known...)
	w.n.tmu.Lock()
	for _, x := range w.n.tunnels {
		have := false
		for _, k := range list {
			if k.local == x.cfg.local {
				have = true
			}
		}
		if !have {
			list = append(list, x.cfg)
		}
	}
	w.n.tmu.Unlock()
	return list
}

func (w *webServer) freeLocalLocked() string {
	list := w.cfgsLocked()
	for port := 1080; port < 1180; port++ {
		addr := "127.0.0.1:" + strconv.Itoa(port)
		taken := false
		for _, t := range list {
			if t.local == addr {
				taken = true
			}
		}
		if !taken {
			return addr
		}
	}
	return "127.0.0.1:1080"
}

func webTunnelView(n *node, t tunnelCfg) webTunnel {
	v := webTunnel{
		Local:     t.local,
		Hops:      t.hops,
		Pool:      t.pool,
		State:     "off",
		StateText: "остановлен",
	}
	if t.addr != "" {
		v.Address, v.Port = t.addr, t.port
	} else {
		v.Target = tunnelTarget(t)
		v.Key = hex.EncodeToString(t.targetKey)
	}
	if tr := n.findTunnel(t.local); tr != nil && tr.pool != nil {
		st := tr.pool.stats()
		v.Running = true
		v.Uptime = int64(time.Since(tr.started).Seconds())
		v.Chains = st.chains
		v.Conns = st.conns
		v.Active = st.active
		v.Up = st.up
		v.Down = st.down
		v.Built = st.built
		v.Fails = st.fails
		v.LastErr = st.lastErr
		switch {
		case st.chains > 0:
			v.State, v.StateText = "ready", "готов"
		case st.lastErr != "":
			v.State, v.StateText = "error", "ошибка: "+st.lastErr
		default:
			v.State, v.StateText = "build", "строю цепочки"
			if tr.pool.hs != nil && tr.pool.hs.getNote() == "ищу адрес" {
				v.State, v.StateText = "search", "ищу адрес"
			}
		}
	}
	return v
}

func (w *webServer) apiTunnels(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodGet) {
		return
	}
	w.mu.Lock()
	list := w.cfgsLocked()
	w.mu.Unlock()
	out := make([]webTunnel, 0, len(list))
	for _, t := range list {
		out = append(out, webTunnelView(w.n, t))
	}
	webJSON(rw, http.StatusOK, map[string]any{"tunnels": out})
}

func (w *webServer) apiTunnelsAdd(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var req struct {
		Address string `json:"address"`
		Local   string `json:"local"`
		Hops    int    `json:"hops"`
		Pool    int    `json:"pool"`
	}
	if !webDecode(rw, r, &req) {
		return
	}
	addr := strings.TrimSpace(req.Address)
	if addr == "" {
		webError(rw, http.StatusBadRequest, "Впиши адрес сервиса, например xxxxxxxx.b32.kitezh:80. Его даёт владелец сервиса.")
		return
	}
	if _, _, err := splitTunnelAddr(addr); err != nil {
		webError(rw, http.StatusBadRequest, "Адрес не подошёл: "+err.Error()+". Проверь, что скопировал его целиком.")
		return
	}
	if req.Hops == 0 {
		req.Hops = 2
	}
	if req.Pool == 0 {
		req.Pool = 3
	}
	if req.Hops < 1 || req.Hops > 6 {
		webError(rw, http.StatusBadRequest, "Длина туннеля (length) может быть от 1 до 6.")
		return
	}
	if req.Pool < 1 || req.Pool > 10 {
		webError(rw, http.StatusBadRequest, "Количество туннелей (quantity) может быть от 1 до 10.")
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	local := strings.TrimSpace(req.Local)
	if local == "" {
		local = w.freeLocalLocked()
	}
	t, err := parseTunnel([]string{local, addr, "hops=" + strconv.Itoa(req.Hops), "pool=" + strconv.Itoa(req.Pool)})
	if err != nil {
		webError(rw, http.StatusBadRequest, err.Error())
		return
	}
	for _, x := range w.cfgsLocked() {
		if x.local == t.local {
			webError(rw, http.StatusBadRequest, "Локальный порт "+t.local+" уже занят другим туннелем. Выбери другой или оставь поле пустым.")
			return
		}
	}
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "Не удалось прочитать node.conf: "+err.Error())
		return
	}
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		c.tunnels = append(c.tunnels, t)
		return nil
	})
	if err != nil {
		webError(rw, http.StatusInternalServerError, "Туннель не сохранился: "+err.Error())
		return
	}
	w.known = saved.tunnels
	res := map[string]any{"ok": true, "local": t.local}
	if _, err := w.n.addTunnel(t); err != nil {
		res["warn"] = "Туннель сохранён, но не запустился: " + err.Error() + ". Его можно запустить кнопкой в списке."
	}
	webJSON(rw, http.StatusOK, res)
}

func webLocalReq(rw http.ResponseWriter, r *http.Request) (string, bool) {
	if !webMethod(rw, r, http.MethodPost) {
		return "", false
	}
	var req struct {
		Local string `json:"local"`
	}
	if !webDecode(rw, r, &req) {
		return "", false
	}
	return req.Local, true
}

func (w *webServer) apiTunnelsRemove(rw http.ResponseWriter, r *http.Request) {
	local, ok := webLocalReq(rw, r)
	if !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	stopped := w.n.stopTunnel(local)
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "конфиг не прочитан: "+err.Error())
		return
	}
	found := false
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		var keep []tunnelCfg
		for _, x := range c.tunnels {
			if x.local == local {
				found = true
			} else {
				keep = append(keep, x)
			}
		}
		c.tunnels = keep
		return nil
	})
	if err != nil {
		webError(rw, http.StatusInternalServerError, "туннель остановлен, но из конфига не убран: "+err.Error())
		return
	}
	if !found && !stopped {
		webError(rw, http.StatusBadRequest, "нет такого туннеля: "+local)
		return
	}
	w.known = saved.tunnels
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

var errNoTunnel = errors.New("нет такого клиентского туннеля")

func (w *webServer) apiTunnelsUpdate(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var req struct {
		Local string `json:"local"`
		Hops  int    `json:"hops"`
		Pool  int    `json:"pool"`
	}
	if !webDecode(rw, r, &req) {
		return
	}
	if req.Hops < 1 || req.Hops > 6 {
		webError(rw, http.StatusBadRequest, "Длина туннеля (length) может быть от 1 до 6.")
		return
	}
	if req.Pool < 1 || req.Pool > 10 {
		webError(rw, http.StatusBadRequest, "Количество туннелей (quantity) может быть от 1 до 10.")
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "Не удалось прочитать node.conf: "+err.Error())
		return
	}
	var upd tunnelCfg
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		for i := range c.tunnels {
			if c.tunnels[i].local == req.Local {
				c.tunnels[i].hops = req.Hops
				c.tunnels[i].pool = req.Pool
				upd = c.tunnels[i]
				return nil
			}
		}
		return errNoTunnel
	})
	if err != nil {
		if errors.Is(err, errNoTunnel) {
			webError(rw, http.StatusBadRequest, "Туннеля "+req.Local+" нет в конфиге. Обнови страницу.")
		} else {
			webError(rw, http.StatusInternalServerError, "Настройка не сохранилась: "+err.Error())
		}
		return
	}
	w.known = saved.tunnels
	res := map[string]any{"ok": true}
	if w.n.stopTunnel(req.Local) {

		var aerr error
		for i := 0; i < 20; i++ {
			if _, aerr = w.n.addTunnel(upd); aerr == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if aerr != nil {
			res["warn"] = "Настройки сохранены, но туннель не запустился заново: " + aerr.Error() + ". Запусти его кнопкой в списке."
		}
	}
	webJSON(rw, http.StatusOK, res)
}

func (w *webServer) apiTunnelsStop(rw http.ResponseWriter, r *http.Request) {
	local, ok := webLocalReq(rw, r)
	if !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.n.stopTunnel(local) {
		webError(rw, http.StatusBadRequest, "туннель "+local+" не запущен")
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *webServer) apiTunnelsStart(rw http.ResponseWriter, r *http.Request) {
	local, ok := webLocalReq(rw, r)
	if !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n.findTunnel(local) != nil {
		webError(rw, http.StatusBadRequest, "туннель "+local+" уже запущен")
		return
	}
	for _, t := range w.cfgsLocked() {
		if t.local == local {
			if _, err := w.n.addTunnel(t); err != nil {
				webError(rw, http.StatusBadRequest, err.Error())
				return
			}
			webJSON(rw, http.StatusOK, map[string]any{"ok": true})
			return
		}
	}
	webError(rw, http.StatusBadRequest, "нет такого туннеля: "+local)
}
