package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

func webDecode(rw http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		webError(rw, http.StatusBadRequest, fmt.Sprintf("неверный JSON в запросе (%v)", err))
		return false
	}
	return true
}

func webMethod(rw http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		webError(rw, http.StatusMethodNotAllowed, "нужен "+method)
		return false
	}
	return true
}

type webPeer struct {
	Addr      string `json:"addr"`
	Key       string `json:"key"`
	Bootstrap bool   `json:"bootstrap"`
	Seen      int64  `json:"seen"`
}

func webPeerList(n *node) []webPeer {
	boot := map[string]bool{}
	for _, h := range n.bootstrapList() {
		boot[h.addr] = true
	}
	have := map[string]bool{}
	list := []webPeer{}
	for _, p := range n.rt.all() {
		wp := webPeer{Addr: p.addr, Key: hex.EncodeToString(p.key), Bootstrap: boot[p.addr]}
		if !p.seen.IsZero() {
			wp.Seen = p.seen.Unix()
		}
		have[p.addr] = true
		list = append(list, wp)
	}
	for _, h := range n.bootstrapList() {
		if !have[h.addr] {
			list = append(list, webPeer{Addr: h.addr, Key: hex.EncodeToString(h.key), Bootstrap: true})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Bootstrap != list[j].Bootstrap {
			return list[i].Bootstrap
		}
		return list[i].Addr < list[j].Addr
	})
	return list
}

func (w *webServer) apiPeers(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodGet) {
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{"peers": webPeerList(w.n)})
}

const peersAddMax = 64

func (w *webServer) apiPeersAdd(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var req struct {
		Card string `json:"card"`
	}
	if !webDecode(rw, r, &req) {
		return
	}
	text := strings.ReplaceAll(strings.TrimPrefix(req.Card, "\ufeff"), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if j := strings.IndexByte(l, '#'); j >= 0 {
			l = l[:j]
		}
		if strings.TrimSpace(l) != "" {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	if len(lines) == 0 {
		webError(rw, http.StatusBadRequest, "пустое поле: впиши стартовых пиров, по одному на строку, в виде «ip:порт ключ»")
		return
	}
	if len(lines) > peersAddMax {
		webError(rw, http.StatusBadRequest, fmt.Sprintf("слишком много строк (%d): за один раз не больше %d", len(lines), peersAddMax))
		return
	}
	n := w.n
	if n.cfg.peers == "" {
		webError(rw, http.StatusInternalServerError, "в конфиге не задан файл peers")
		return
	}
	have := map[string]bool{}
	for _, x := range n.bootstrapList() {
		have[x.addr] = true
	}
	added := 0
	var skipped []string
	for i, line := range lines {
		hops, err := parsePeerLines(line, fmt.Sprintf("строка %d", i+1))
		if err != nil || len(hops) != 1 {
			msg := fmt.Sprintf("строка %d: нужно «ip:порт ключ» (ключ 64 hex-символа, адрес только ip)", i+1)
			skipped = append(skipped, msg)
			continue
		}
		h := hops[0]
		if bytes.Equal(h.key, n.kp.Public) {
			skipped = append(skipped, fmt.Sprintf("%s: это твой собственный узел", h.addr))
			continue
		}
		if have[h.addr] {
			skipped = append(skipped, h.addr+": уже есть в стартовых пирах")
			continue
		}
		if err := addBootstrapPeer(n.cfg.peers, h); err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: не записалось в %s (%v)", h.addr, n.cfg.peers, err))
			continue
		}
		have[h.addr] = true
		n.addBootstrap(h)
		added++
	}
	if added == 0 {
		webError(rw, http.StatusBadRequest, "ничего не добавлено. "+strings.Join(skipped, "; "))
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{"ok": true, "added": added, "skipped": len(skipped), "reasons": skipped})
}

func (w *webServer) apiPeersRemove(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var req struct {
		Addr string `json:"addr"`
	}
	if !webDecode(rw, r, &req) {
		return
	}
	n := w.n
	found := false
	for _, x := range n.bootstrapList() {
		if x.addr == req.Addr {
			found = true
		}
	}
	if !found {
		webError(rw, http.StatusBadRequest, "убрать можно только стартовых пиров; найденных узел ведёт сам")
		return
	}
	if _, err := removeBootstrapPeer(n.cfg.peers, req.Addr); err != nil {
		webError(rw, http.StatusInternalServerError, fmt.Sprintf("не записалось в %s: %v", n.cfg.peers, err))
		return
	}
	n.removeBootstrap(req.Addr)
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

type webPeerCheck struct {
	Addr string `json:"addr"`
	OK   bool   `json:"ok"`
	MS   int64  `json:"ms"`
}

func (w *webServer) apiPeersCheck(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	list := webPeerList(w.n)
	if len(list) > peerShow {
		list = list[:peerShow]
	}
	res := make([]webPeerCheck, len(list))
	var wg sync.WaitGroup
	for i, p := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", p.Addr, 3*time.Second)
			res[i] = webPeerCheck{Addr: p.Addr}
			if err == nil {
				c.Close()
				res[i].OK = true
				res[i].MS = time.Since(t0).Milliseconds()
			}
		}()
	}
	wg.Wait()
	webJSON(rw, http.StatusOK, map[string]any{"checks": res})
}
