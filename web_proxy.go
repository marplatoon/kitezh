package main

import (
	"fmt"
	"net/http"
	"strings"
)

type webProxyAddr struct {
	Address		string	`json:"address"`
	Port		int	`json:"port"`
	State		string	`json:"state"`
	StateText	string	`json:"stateText"`
	Chains		int	`json:"chains"`
	Conns		int64	`json:"conns"`
	Active		int64	`json:"active"`
	Up		int64	`json:"up"`
	Down		int64	`json:"down"`
	IdleSec		int64	`json:"idleSec"`
}

type webProxy struct {
	On		bool		`json:"on"`
	Listen		string		`json:"listen"`
	Hops		int		`json:"hops"`
	Pool		int		`json:"pool"`
	State		string		`json:"state"`
	StateText	string		`json:"stateText"`
	Pac		string		`json:"pac"`
	Addrs		[]webProxyAddr	`json:"addrs"`
}

type webProxyShort struct {
	On	bool	`json:"on"`
	Listen	string	`json:"listen"`
	State	string	`json:"state"`
	Addrs	int	`json:"addrs"`
}

func proxyView(n *node) webProxy {
	v := webProxy{State: "off", StateText: "выключен", Addrs: []webProxyAddr{}}
	if n.proxy == nil {
		return v
	}
	cfg, state, note, list := n.proxy.snapshot()
	v.On = !cfg.off
	v.Listen, v.Hops, v.Pool = cfg.listen, cfg.hops, cfg.pool
	v.Pac = "http://" + cfg.listen + "/proxy.pac"
	v.State = state
	switch state {
	case "ok":
		v.StateText = "слушает " + cfg.listen
	case "error":
		v.StateText = note
	}
	for _, it := range list {
		e := it.e
		st := e.pool.stats()
		a := webProxyAddr{
			Address:	e.addr, Port: int(e.port), Chains: st.chains,
			Conns:	st.conns, Active: st.active, Up: st.up, Down: st.down,
			IdleSec:	int64(it.idle.Seconds()),
		}
		switch {
		case e.pool.usable() > 0:
			a.State, a.StateText = "ready", "готов"
		case st.lastErr != "":
			a.State, a.StateText = "error", "ошибка: "+st.lastErr
		case e.target.getNote() == "ищу адрес":
			a.State, a.StateText = "search", "ищу адрес"
		default:
			a.State, a.StateText = "build", "строю цепочки"
		}
		v.Addrs = append(v.Addrs, a)
	}
	return v
}

func proxyShort(n *node) webProxyShort {
	v := proxyView(n)
	return webProxyShort{On: v.On, Listen: v.Listen, State: v.State, Addrs: len(v.Addrs)}
}

func (w *webServer) apiProxy(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodGet) {
		return
	}
	webJSON(rw, http.StatusOK, proxyView(w.n))
}

func (w *webServer) apiProxyUpdate(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var in struct {
		On	*bool	`json:"on"`
		Listen	*string	`json:"listen"`
		Hops	*int	`json:"hops"`
		Pool	*int	`json:"pool"`
	}
	if !webDecode(rw, r, &in) {
		return
	}
	if w.n.proxy == nil {
		webError(rw, http.StatusInternalServerError, "прокси не готов: подожди секунду и повтори")
		return
	}
	old := w.n.proxy.config()
	cur := old
	if in.On != nil {
		cur.off = !*in.On
	}
	if in.Listen != nil {
		l, err := normalizeProxyListen(strings.TrimSpace(*in.Listen))
		if err != nil {
			webError(rw, http.StatusBadRequest, err.Error())
			return
		}
		cur.listen = l
	}
	if in.Hops != nil {
		if *in.Hops < 1 || *in.Hops > 6 {
			webError(rw, http.StatusBadRequest, "Длина (hops): число от 1 до 6")
			return
		}
		cur.hops = *in.Hops
	}
	if in.Pool != nil {
		if *in.Pool < 1 || *in.Pool > 10 {
			webError(rw, http.StatusBadRequest, "Количество (pool): число от 1 до 10")
			return
		}
		cur.pool = *in.Pool
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "конфиг не прочитан: "+err.Error())
		return
	}
	cand := *base
	cand.proxy = cur
	if err := checkConfig(&cand); err != nil {
		webError(rw, http.StatusBadRequest, "так нельзя: "+err.Error())
		return
	}

	if err := w.n.proxy.apply(cur); err != nil {
		webError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		c.proxy = cur
		return nil
	}); err != nil {
		w.n.proxy.apply(old)
		webError(rw, http.StatusInternalServerError, err.Error())
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{"ok": true, "proxy": proxyView(w.n)})
}

func (w *webServer) apiProxyClose(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var in struct {
		Address	string	`json:"address"`
		Port	int	`json:"port"`
	}
	if !webDecode(rw, r, &in) {
		return
	}
	if in.Port == 0 {
		in.Port = defaultServicePort
	}
	if w.n.proxy == nil || !w.n.proxy.closeAddr(in.Address, in.Port) {
		webError(rw, http.StatusBadRequest, fmt.Sprintf("Адрес %s:%d сейчас не открыт через прокси.", in.Address, in.Port))
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
}
