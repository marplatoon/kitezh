package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type webSettings struct {
	Listen      string `json:"listen"`
	Announce    string `json:"announce"`
	ServiceHops string `json:"servicehops"`
	Allow       string `json:"allow"`
	Shape       string `json:"shape"`
	Web         string `json:"web"`
	Transit     string `json:"transit"`
}

func settingsFromConfig(c *nodeConfig) webSettings {
	s := webSettings{Listen: c.listen, Announce: c.announce, ServiceHops: settingValue(c, "servicehops"), Shape: c.shape, Web: c.web, Transit: settingValue(c, "transit")}
	if s.Web == "" {
		s.Web = "off"
	}
	list := make([]string, 0, len(c.allow))
	for ap := range c.allow {
		list = append(list, ap.String())
	}
	sort.Strings(list)
	s.Allow = strings.Join(list, ",")
	return s
}

func applySettings(c *nodeConfig, s webSettings) error {
	c.listen, c.announce, c.allow, c.shape, c.serviceHops = "", "", nil, "", 0
	c.noTransit = false
	set := func(name, v string) error {
		v = strings.TrimSpace(v)
		if v == "" {
			return nil
		}
		return c.setOne(name, v)
	}
	if err := set("listen", s.Listen); err != nil {
		return err
	}
	if err := set("announce", s.Announce); err != nil {
		return err
	}
	if err := set("transit", s.Transit); err != nil {
		return err
	}
	if v := strings.TrimSpace(s.ServiceHops); v != "" {
		h, err := strconv.Atoi(v)
		if err != nil || h < 1 || h > 6 {
			return errors.New("длина серверного туннеля по умолчанию: число от 1 до 6")
		}
		c.serviceHops = h
	}
	if err := set("allow", s.Allow); err != nil {
		return err
	}
	if err := set("shape", s.Shape); err != nil {
		return err
	}
	if c.shape != "" {

		if _, err := loadShape(c.shape); err != nil {
			return fmt.Errorf("shape: %v", err)
		}
	}
	if strings.TrimSpace(s.Web) == "" {
		return errors.New("web: укажи адрес (127.0.0.1:7575) или off")
	}
	return c.setOne("web", strings.TrimSpace(s.Web))
}

func (w *webServer) apiSettingsGet(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "конфиг не прочитан: "+err.Error())
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{
		"settings": settingsFromConfig(base),
		"restart":  formatSettings(base) != formatSettings(w.n.cfg),
	})
}

func (w *webServer) apiSettingsSet(rw http.ResponseWriter, r *http.Request) {
	var s webSettings
	if !webDecode(rw, r, &s) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "конфиг не прочитан: "+err.Error())
		return
	}
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		return applySettings(c, s)
	})
	if err != nil {
		webError(rw, http.StatusBadRequest, err.Error())
		return
	}
	w.restart = formatSettings(saved) != formatSettings(w.n.cfg)
	webJSON(rw, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": settingsFromConfig(saved),
		"restart":  w.restart,
	})
}

func (w *webServer) apiTransit(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var in struct {
		On *bool `json:"on"`
	}
	if !webDecode(rw, r, &in) {
		return
	}
	if in.On == nil {
		webError(rw, http.StatusBadRequest, "on: нужно true или false")
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "конфиг не прочитан: "+err.Error())
		return
	}
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		c.noTransit = !*in.On
		return nil
	})
	if err != nil {
		webError(rw, http.StatusBadRequest, err.Error())
		return
	}
	w.restart = formatSettings(saved) != formatSettings(w.n.cfg)
	webJSON(rw, http.StatusOK, map[string]any{
		"ok":      true,
		"transit": webTransit{On: !saved.noTransit},
		"restart": w.restart,
	})
}

func (w *webServer) apiSettings(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.apiSettingsGet(rw, r)
	case http.MethodPost:
		w.apiSettingsSet(rw, r)
	default:
		webError(rw, http.StatusMethodNotAllowed, "нужен GET или POST")
	}
}

func (w *webServer) apiRestart(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(300 * time.Millisecond)
		w.n.persist()
		fmt.Println("Перезапуск узла из веб-панели")
		if err := restartProcess(); err != nil {
			fmt.Println("Перезапуск не удался, узел продолжает работать:", err)
		}
	}()
}

func (w *webServer) apiQuit(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(300 * time.Millisecond)
		w.n.persist()
		fmt.Println("Узел остановлен из веб-панели")
		os.Exit(0)
	}()
}
