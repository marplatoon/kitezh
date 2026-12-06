package main

import (
	"net/http"
)

type webReach struct {
	State    string `json:"state"`
	IP       string `json:"ip"`
	At       int64  `json:"at"`
	Note     string `json:"note"`
	Checking bool   `json:"checking"`
}

func webReachOf(n *node) webReach {
	s := n.reach.snapshot()
	r := webReach{State: s.State, IP: s.IP, Note: s.Note, Checking: s.Busy}
	if !s.At.IsZero() {
		r.At = s.At.Unix()
	}
	return r
}

func (w *webServer) apiReachCheck(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	n := w.n
	if n.cfg.noTransit {
		webError(rw, http.StatusBadRequest, "transit выключен: узел не принимает входящие подключения. Включи transit в «Консоли» или «Настройках» и перезапусти узел")
		return
	}
	if n.cfg.listenAddr() == "" {
		webError(rw, http.StatusBadRequest, "узел не принимает входящие подключения: впиши порт для приёма в «Настройках» и перезапусти узел")
		return
	}
	if len(n.rt.all()) < 1 {
		webError(rw, http.StatusBadRequest, "в таблице мало пиров для проверки: добавь стартовых пиров")
		return
	}
	if n.reach.snapshot().Busy {
		webJSON(rw, http.StatusOK, map[string]any{"ok": true, "checking": true})
		return
	}
	go n.checkReach()
	webJSON(rw, http.StatusOK, map[string]any{"ok": true, "checking": true})
}
