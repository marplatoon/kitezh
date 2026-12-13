package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	proxyIdle	= 10 * time.Minute
	proxyMaxPools	= 16
	proxyWaitFirst	= 90 * time.Second
	proxyPollEvery	= 300 * time.Millisecond
	proxyCleanEvery	= time.Minute
)

type proxyError struct {
	code	int
	title	string
	text	string
	hint	string
}

func (e *proxyError) Error() string	{ return e.text }

type proxyEntry struct {
	key	string
	addr	string
	port	uint16
	pool	*circuitPool
	target	*hsTarget
	since	time.Time
	last	time.Time
}

type httpProxy struct {
	n	*node
	rp	*httputil.ReverseProxy

	mu	sync.Mutex
	cfg	proxyCfg
	ln	net.Listener
	srv	*http.Server
	state	string
	note	string
	entries	map[string]*proxyEntry
}

func newHttpProxy(n *node) *httpProxy {
	p := &httpProxy{n: n, cfg: defaultProxy(), state: "off", entries: map[string]*proxyEntry{}}
	tr := &http.Transport{
		DialContext:		p.dial,
		MaxIdleConnsPerHost:	4,
		IdleConnTimeout:	60 * time.Second,
		ResponseHeaderTimeout:	90 * time.Second,
		DisableCompression:	true,
	}
	p.rp = &httputil.ReverseProxy{
		Rewrite:	proxyRewrite,
		Transport:	tr,
		ErrorHandler:	p.fail,
		ErrorLog:	log.New(io.Discard, "", 0),
	}
	go p.cleanLoop()
	return p
}

func proxyRewrite(pr *httputil.ProxyRequest) {
	pr.Out.URL.Scheme = "http"
	pr.Out.URL.Host = pr.In.URL.Host
	pr.Out.URL.User = nil
	pr.Out.Host = pr.In.Host
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Via",
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-Ip"} {
		pr.Out.Header.Del(h)
	}
}

func (p *httpProxy) stopLocked() {
	if p.srv != nil {
		p.srv.Close()
	}
	p.srv, p.ln = nil, nil
}

func (p *httpProxy) apply(c proxyCfg) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.listen == "" {
		c.listen = defaultProxyListen
	}
	if c.hops < 1 {
		c.hops = defaultProxyHops
	}
	if c.pool < 1 {
		c.pool = defaultProxyPool
	}
	if c.off {
		wasOn := p.ln != nil
		p.stopLocked()
		p.cfg = c
		p.state, p.note = "off", ""
		if wasOn {
			fmt.Println("HTTP-прокси выключен")
		}
		return nil
	}
	if p.ln != nil && p.cfg.listen == c.listen {
		p.cfg = c
		return nil
	}
	ln, err := listenRetry(func() (net.Listener, error) { return net.Listen("tcp", c.listen) })
	if err != nil {
		_, port, _ := net.SplitHostPort(c.listen)
		msg := fmt.Sprintf("не удалось открыть порт %s: скорее всего, он занят другой программой. Поменяй порт в «Настройках» (%v)", port, err)
		if p.ln == nil {
			p.cfg = c
			p.state, p.note = "error", msg
		}
		return errors.New(msg)
	}
	p.stopLocked()
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	p.cfg, p.ln, p.srv = c, ln, srv
	p.state, p.note = "ok", ""
	go srv.Serve(ln)
	fmt.Printf("HTTP-прокси слушает на %s (для браузера, см. «Консоль»)\n", c.listen)
	return nil
}

func (p *httpProxy) config() proxyCfg {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg
}

func (p *httpProxy) closeLocked(e *proxyEntry, why string) {
	delete(p.entries, e.key)
	e.pool.shutdown()
	fmt.Println("HTTP-прокси: адрес", e.key, "закрыт:", why)
}

func (p *httpProxy) closeAddr(addr string, port int) bool {
	key := strings.ToLower(strings.TrimSpace(addr)) + ":" + strconv.Itoa(port)
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[key]
	if e == nil {
		return false
	}
	p.closeLocked(e, "закрыт вручную")
	return true
}

func (p *httpProxy) cleanLoop() {
	for range time.Tick(proxyCleanEvery) {
		now := time.Now()
		p.mu.Lock()
		for _, e := range p.entries {
			if e.pool.connsActive.Load() > 0 {
				e.last = now
				continue
			}
			if now.Sub(e.last) > proxyIdle {
				p.closeLocked(e, "простой 10 минут")
			}
		}
		p.mu.Unlock()
	}
}

func (p *circuitPool) usable() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := 0
	for _, pc := range p.list {
		if !pc.retired {
			k++
		}
	}
	return k
}

func (p *httpProxy) open(host string, pub ed25519.PublicKey, port uint16) (*proxyEntry, error) {
	key := host + ":" + strconv.Itoa(int(port))
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[key]; e != nil && !e.pool.stopped() {
		e.last = time.Now()
		return e, nil
	}
	if len(p.entries) >= proxyMaxPools {
		var old *proxyEntry
		for _, x := range p.entries {
			if x.pool.connsActive.Load() > 0 {
				continue
			}
			if old == nil || x.last.Before(old.last) {
				old = x
			}
		}
		if old == nil {
			return nil, &proxyError{code: http.StatusServiceUnavailable, title: "Kitezh: слишком много открытых адресов",
				text:	fmt.Sprintf("Через прокси уже открыто %d адресов, и все заняты.", proxyMaxPools),
				hint:	"Подожди, пока какой-нибудь освободится (10 минут без запросов), или закрой ненужный во вкладке «Клиентские туннели»."}
		}
		p.closeLocked(old, "вытеснен: открыто слишком много адресов")
	}
	hops, size := p.cfg.hops, p.cfg.pool
	if hops < 1 {
		hops = defaultProxyHops
	}
	if size < 1 {
		size = defaultProxyPool
	}
	pool := newPool(p.n.cs, p.n.kp, nil, hops, "", nil, size)
	t := &hsTarget{n: p.n, pub: pub, hopsN: hops, port: port, note: "ищу адрес"}
	pool.hs = t
	now := time.Now()
	e := &proxyEntry{key: key, addr: host, port: port, pool: pool, target: t, since: now, last: now}
	p.entries[key] = e
	go pool.maintain()
	fmt.Println("HTTP-прокси: открываю адрес", key)
	return e, nil
}

func proxyBuildError(last string, timeout bool) *proxyError {
	code := http.StatusBadGateway
	if timeout {
		code = http.StatusGatewayTimeout
	}
	text := "Адрес не открылся за 90 секунд."
	if last != "" {
		text = "Не удалось открыть адрес: " + last
	}
	hint := "Подожди минуту и обнови страницу. Если не помогает, посмотри вкладку «Журнал»."
	switch {
	case strings.Contains(last, "пиров"):
		hint = "Добавь стартовых пиров во вкладке «NetDB» и подожди минуту: узлу нужно найти других."
	case strings.Contains(last, "адрес не найден"):
		hint = "Проверь, что адрес скопирован целиком. Если сервис запущен недавно, подожди 2-3 минуты: адрес публикуется не сразу."
	case strings.Contains(last, "сервис не отвечает"):
		hint = "Сервис выключен или недоступен. Попроси владельца проверить его узел."
	}
	return &proxyError{code: code, title: "Kitezh: адрес не открылся", text: text, hint: hint}
}

func (p *httpProxy) waitReady(ctx context.Context, e *proxyEntry) error {
	f0 := e.pool.stats().fails
	deadline := time.NewTimer(proxyWaitFirst)
	defer deadline.Stop()
	tick := time.NewTicker(proxyPollEvery)
	defer tick.Stop()
	for {
		if e.pool.stopped() {
			return &proxyError{code: http.StatusBadGateway, title: "Kitezh: адрес закрыт",
				text:	"Адрес закрыли, пока он открывался.", hint: "Обнови страницу."}
		}
		if e.pool.usable() > 0 {
			return nil
		}
		if st := e.pool.stats(); st.fails-f0 >= 2 && st.lastErr != "" {
			return proxyBuildError(st.lastErr, false)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return proxyBuildError(e.pool.stats().lastErr, true)
		case <-tick.C:
		}
	}
}

func (p *httpProxy) dial(ctx context.Context, network, hostport string) (net.Conn, error) {
	bad := func(text string) error {
		return &proxyError{code: http.StatusBadRequest, title: "Kitezh: неверный адрес", text: text,
			hint:	"Адрес не похож на b32: проверь, что скопировал его целиком (он оканчивается на .b32.kitezh)."}
	}
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, bad("Не разобрать адрес " + hostport)
	}
	host = strings.ToLower(host)
	pn, err := strconv.Atoi(ps)
	if err != nil || pn < 1 || pn > 65535 {
		return nil, bad("Порт " + ps + " не подходит: нужно число от 1 до 65535.")
	}
	pub, err := parseHsAddress(host)
	if err != nil {
		return nil, bad(err.Error())
	}
	e, err := p.open(host, pub, uint16(pn))
	if err != nil {
		return nil, err
	}
	if err := p.waitReady(ctx, e); err != nil {
		return nil, err
	}
	p.mu.Lock()
	e.last = time.Now()
	p.mu.Unlock()
	a, b := net.Pipe()
	go e.pool.handle(b)
	return a, nil
}

func (p *httpProxy) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(rw, r)
		return
	}
	if !r.URL.IsAbs() {
		p.direct(rw, r)
		return
	}
	host := strings.ToLower(r.URL.Hostname())
	if !strings.HasSuffix(host, hsSuffix) {
		proxyForbidden(rw)
		return
	}
	if _, err := parseHsAddress(host); err != nil {
		proxyPage(rw, http.StatusBadRequest, "Kitezh: неверный адрес", err.Error(),
			"Адрес не похож на b32: проверь, что скопировал его целиком (он оканчивается на .b32.kitezh).")
		return
	}
	if r.URL.Scheme != "http" {
		proxyPage(rw, http.StatusBadRequest, "Kitezh: нужен http", "Простым запросом через прокси открывается только http://.",
			"Набери в адресной строке http://адрес.b32.kitezh (не https).")
		return
	}
	if strings.ToLower(hostOnly(r.Host)) != host {
		proxyForbidden(rw)
		return
	}
	p.rp.ServeHTTP(rw, r)
}

func hostOnly(hp string) string {
	if h, _, err := net.SplitHostPort(hp); err == nil {
		return h
	}
	return hp
}

func proxyForbidden(rw http.ResponseWriter) {
	proxyPage(rw, http.StatusForbidden, "Kitezh: доступ закрыт",
		"Через этот прокси открываются только адреса .b32.kitezh. Выхода на обычные сайты нет (так задумано).",
		"Обычные сайты открывай без прокси. Для этого в браузере выбери «Автоматическая настройка прокси» и вставь ссылку на proxy.pac из вкладки «Консоль».")
}

func proxyHostOK(cfg proxyCfg, host string) bool {
	host = strings.ToLower(host)
	if host == strings.ToLower(cfg.listen) {
		return true
	}
	_, port, err := net.SplitHostPort(cfg.listen)
	return err == nil && host == net.JoinHostPort("localhost", port)
}

func (p *httpProxy) direct(rw http.ResponseWriter, r *http.Request) {
	cfg := p.config()
	if !proxyHostOK(cfg, r.Host) {
		http.Error(rw, "неверный Host", http.StatusForbidden)
		return
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/proxy.pac" {
		h := rw.Header()
		h.Set("Content-Type", "application/x-ns-proxy-autoconfig")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		fmt.Fprintf(rw, "function FindProxyForURL(url, host) { if (dnsDomainIs(host, %q)) return \"PROXY %s\"; return \"DIRECT\"; }\n", hsSuffix, cfg.listen)
		return
	}
	proxyPage(rw, http.StatusNotFound, "Kitezh: это HTTP-прокси", "Это HTTP-прокси узла Kitezh, обычных страниц здесь нет.",
		"Настрой браузер на этот прокси (см. вкладку «Консоль») и набери адрес .b32.kitezh.")
}

func (p *httpProxy) connect(rw http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "443"
	}
	host = strings.ToLower(host)
	if !strings.HasSuffix(host, hsSuffix) {
		proxyForbidden(rw)
		return
	}
	remote, err := p.dial(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		p.fail(rw, r, err)
		return
	}
	hj, ok := rw.(http.Hijacker)
	if !ok {
		remote.Close()
		proxyPage(rw, http.StatusInternalServerError, "Kitezh: внутренняя ошибка", "Сервер не умеет переключать соединение.", "")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		remote.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		remote.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(remote, brw.Reader)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(conn, remote)
		done <- struct{}{}
	}()
	<-done
	conn.Close()
	remote.Close()
	<-done
}

func (p *httpProxy) fail(rw http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	var pe *proxyError
	if errors.As(err, &pe) {
		proxyPage(rw, pe.code, pe.title, pe.text, pe.hint)
		return
	}
	port := "80"
	if _, ps, e := net.SplitHostPort(r.Host); e == nil {
		port = ps
	}
	proxyPage(rw, http.StatusBadGateway, "Kitezh: сервис не ответил",
		"Соединение с сервисом оборвалось, не дав ответа.",
		"Проверь, что на этом адресе открыт порт "+port+" и сервис включён. Если сайт только что запустили, подожди минуту и обнови страницу.")
}

const proxyPageTpl = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>%s</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{background:#ffffee;color:#5a0000;font:16px/1.5 arial,helvetica,sans-serif;margin:0;padding:24px}
.post{max-width:640px;margin:0 auto;background:#f0e0d6;border:1px solid #a07c70;padding:16px 20px}
h1{color:#af0a0f;font-size:22px;margin:0 0 12px}
p{margin:8px 0;max-width:80ch}
.err{color:#9c0a0f}
.hint{color:#3f6a00}
.muted{color:#6b4a3f}</style></head>
<body><div class="post"><h1>%s</h1><p class="err">[ОШИБКА] %s</p>%s<p class="muted">Kitezh</p></div></body></html>
`

func proxyPage(rw http.ResponseWriter, code int, title, text, hint string) {
	h := rw.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	rw.WriteHeader(code)
	hintHTML := ""
	if hint != "" {
		hintHTML = `<p class="hint">&gt; ` + html.EscapeString(hint) + `</p>`
	}
	fmt.Fprintf(rw, proxyPageTpl, html.EscapeString(title), html.EscapeString(title), html.EscapeString(text), hintHTML)
}

type proxyEntryInfo struct {
	e	*proxyEntry
	idle	time.Duration
}

func (p *httpProxy) snapshot() (cfg proxyCfg, state, note string, list []proxyEntryInfo) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, e := range p.entries {
		idle := now.Sub(e.last)
		if e.pool.connsActive.Load() > 0 {
			idle = 0
		}
		list = append(list, proxyEntryInfo{e: e, idle: idle})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].e.key < list[j].e.key })
	return p.cfg, p.state, p.note, list
}
