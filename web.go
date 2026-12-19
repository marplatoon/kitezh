package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var webIndexHTML string

const (
	webTokenHeader = "X-Kitezh-Token"
	webBodyMax     = 64 * 1024
	webLogDefault  = 100
)

type webServer struct {
	n       *node
	ring    *logRing
	confAbs string
	token   string
	hosts   map[string]bool
	page    string

	mu    sync.Mutex
	known []tunnelCfg
	svcs  []serviceCfg

	restart bool
}

func startWeb(n *node, ring *logRing, confAbs string) (string, error) {
	addr := n.cfg.web
	if addr == "" {
		return "", nil
	}
	if _, err := normalizeWeb(addr); err != nil {
		return "", err
	}
	ln, err := listenRetry(func() (net.Listener, error) { return net.Listen("tcp", addr) })
	if err != nil {
		return "", err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		ln.Close()
		return "", err
	}
	tok := hex.EncodeToString(raw)

	real := ln.Addr().String()
	_, port, _ := net.SplitHostPort(real)
	w := &webServer{
		n:       n,
		ring:    ring,
		confAbs: confAbs,
		token:   tok,
		hosts:   map[string]bool{real: true, "127.0.0.1:" + port: true, "localhost:" + port: true},
		page:    strings.Replace(webIndexHTML, "{{TOKEN}}", tok, 1),
		known:   append([]tunnelCfg(nil), n.cfg.tunnels...),
		svcs:    append([]serviceCfg(nil), n.cfg.services...),
	}
	srv := &http.Server{
		Handler:           w.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	go srv.Serve(ln)
	return real, nil
}

func (w *webServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", w.serveIndex)
	mux.HandleFunc("/api/status", w.apiStatus)
	mux.HandleFunc("/api/log", w.apiLog)
	mux.HandleFunc("/api/peers", w.apiPeers)
	mux.HandleFunc("/api/peers/add", w.apiPeersAdd)
	mux.HandleFunc("/api/peers/remove", w.apiPeersRemove)
	mux.HandleFunc("/api/peers/check", w.apiPeersCheck)
	mux.HandleFunc("/api/tunnels", w.apiTunnels)
	mux.HandleFunc("/api/tunnels/add", w.apiTunnelsAdd)
	mux.HandleFunc("/api/tunnels/remove", w.apiTunnelsRemove)
	mux.HandleFunc("/api/tunnels/stop", w.apiTunnelsStop)
	mux.HandleFunc("/api/tunnels/start", w.apiTunnelsStart)
	mux.HandleFunc("/api/tunnels/update", w.apiTunnelsUpdate)
	mux.HandleFunc("/api/services", w.apiServices)
	mux.HandleFunc("/api/services/add", w.apiServicesAdd)
	mux.HandleFunc("/api/services/remove", w.apiServicesRemove)
	mux.HandleFunc("/api/services/update", w.apiServicesUpdate)
	mux.HandleFunc("/api/reach/check", w.apiReachCheck)
	mux.HandleFunc("/api/settings", w.apiSettings)
	mux.HandleFunc("/api/transit", w.apiTransit)
	mux.HandleFunc("/api/proxy", w.apiProxy)
	mux.HandleFunc("/api/proxy/update", w.apiProxyUpdate)
	mux.HandleFunc("/api/proxy/close", w.apiProxyClose)
	mux.HandleFunc("/api/quit", w.apiQuit)
	mux.HandleFunc("/api/restart", w.apiRestart)
	return w.guard(mux)
}

func (w *webServer) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !w.hosts[r.Host] {
			http.Error(rw, "неверный Host", http.StatusForbidden)
			return
		}
		h := rw.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Method != http.MethodPost {
				http.Error(rw, "метод не поддерживается", http.StatusMethodNotAllowed)
				return
			}
			got := r.Header.Get(webTokenHeader)
			if subtle.ConstantTimeCompare([]byte(got), []byte(w.token)) != 1 {
				http.Error(rw, "нужен токен страницы: обнови её", http.StatusForbidden)
				return
			}
			ct := strings.ToLower(r.Header.Get("Content-Type"))
			if !strings.HasPrefix(ct, "application/json") {
				http.Error(rw, "нужен Content-Type: application/json", http.StatusUnsupportedMediaType)
				return
			}
			r.Body = http.MaxBytesReader(rw, r.Body, webBodyMax)
		}
		next.ServeHTTP(rw, r)
	})
}

func (w *webServer) serveIndex(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(rw, w.page)
}

func webJSON(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(code)
	json.NewEncoder(rw).Encode(v)
}

func webError(rw http.ResponseWriter, code int, msg string) {
	webJSON(rw, code, map[string]string{"error": msg})
}

type webStatus struct {
	Key       string        `json:"key"`
	Card      string        `json:"card"`
	Listen    string        `json:"listen"`
	Announce  string        `json:"announce"`
	Conf      string        `json:"conf"`
	Peers     int           `json:"peers"`
	Bootstrap int           `json:"bootstrap"`
	Tunnels   int           `json:"tunnels"`
	Address   string        `json:"address"`
	Uptime    int64         `json:"uptime"`
	Up        int64         `json:"up"`
	Down      int64         `json:"down"`
	Reach     webReach      `json:"reach"`
	Restart   bool          `json:"restart"`
	Transit   webTransit    `json:"transit"`
	NetClass  string        `json:"netclass"`
	LocalAddr string        `json:"localaddr"`
	Proxy     webProxyShort `json:"proxy"`
}

type webTransit struct {
	On bool `json:"on"`
}

func (w *webServer) apiStatus(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		webError(rw, http.StatusMethodNotAllowed, "только GET")
		return
	}
	n := w.n
	key := hex.EncodeToString(n.kp.Public)
	st := webStatus{
		Key:       key,
		Listen:    n.cfg.listen,
		Announce:  n.cfg.announce,
		Conf:      w.confAbs,
		Peers:     len(n.rt.all()),
		Bootstrap: len(n.bootstrapList()),
		Tunnels:   n.tunnelCount(),
		Uptime:    int64(time.Since(n.started).Seconds()),
	}
	st.Up, st.Down = n.trafficTotals()
	st.Address, _ = w.serviceAddress()
	st.Reach = webReachOf(n)
	st.Transit = webTransit{On: !n.cfg.noTransit}
	st.NetClass, st.LocalAddr = classifyLocalAddrs()
	st.Proxy = proxyShort(n)
	w.mu.Lock()
	st.Restart = w.restart
	w.mu.Unlock()
	if a := n.announceAddr(); a != "" {
		st.Card = a + " " + key
	}
	webJSON(rw, http.StatusOK, st)
}

func (w *webServer) apiLog(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		webError(rw, http.StatusMethodNotAllowed, "только GET")
		return
	}
	cnt := webLogDefault
	if s := r.URL.Query().Get("n"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 1 {
			webError(rw, http.StatusBadRequest, "n: нужно число от 1")
			return
		}
		cnt = v
	}
	if cnt > logKeep {
		cnt = logKeep
	}
	lines := w.ring.tail(cnt)
	if lines == nil {
		lines = []string{}
	}
	webJSON(rw, http.StatusOK, map[string]any{"lines": lines})
}
