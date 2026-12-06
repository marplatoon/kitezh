package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type webSvc struct {
	ID         string `json:"id"`
	Port       int    `json:"port"`
	Local      string `json:"local"`
	Name       string `json:"name"`
	Address    string `json:"address"`
	Full       string `json:"full"`
	Key        string `json:"key"`
	Hops       int    `json:"hops"`
	Points     int    `json:"points"`
	PointsHave int    `json:"pointsHave"`
	State      string `json:"state"`
	StateText  string `json:"stateText"`
	Published  int64  `json:"published"`
}

func svcKey(s serviceCfg) string {
	if s.key == "" {
		return serviceKeyFile
	}
	return s.key
}

func (w *webServer) keyFile(key string) string {
	return filepath.Join(filepath.Dir(w.confAbs), key)
}

func (w *webServer) keyAddress(key string) (string, error) {
	sk, err := loadService(w.keyFile(key))
	if err != nil {
		return "", err
	}
	return hsAddress(sk.edPub), nil
}

func (w *webServer) serviceAddress() (string, error) {
	w.mu.Lock()
	key := ""
	if len(w.svcs) > 0 {
		key = svcKey(w.svcs[0])
	}
	w.mu.Unlock()
	if key == "" {
		return "", nil
	}
	addr, err := w.keyAddress(key)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return addr, nil
}

func splitSvcID(id string) (string, int, bool) {
	i := strings.LastIndexByte(id, ':')
	if i <= 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(id[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return id[:i], port, true
}

func normalizeServiceLocal(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", errors.New("Укажи, куда вести соединения: порт (например 8000) или ip:порт.")
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 1 || n > 65535 {
			return "", errors.New("Локальный порт должен быть числом от 1 до 65535.")
		}
		return "127.0.0.1:" + strconv.Itoa(n), nil
	}
	ap, err := netip.ParseAddrPort(v)
	if err != nil {
		return "", errors.New("«" + v + "» не похоже на порт или ip:порт. Пример: 8000 или 192.168.1.5:8000.")
	}
	if ap.Addr().IsUnspecified() || ap.Port() == 0 {
		return "", errors.New("Адрес «" + v + "» не подходит. Для сервиса на этом компьютере напиши просто порт, например 8000.")
	}
	return ap.String(), nil
}

func (w *webServer) apiServices(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodGet) {
		return
	}
	w.mu.Lock()
	list := append([]serviceCfg(nil), w.svcs...)
	w.mu.Unlock()

	addrs := map[string]string{}
	kerrs := map[string]error{}
	hsts := map[string]hsStatus{}
	keyError := ""
	out := make([]webSvc, 0, len(list))
	for _, s := range list {
		key := svcKey(s)
		if _, done := hsts[key]; !done {
			hsts[key] = w.n.hsStatus(key)
			addrs[key], kerrs[key] = w.keyAddress(key)
			if kerrs[key] != nil && keyError == "" {
				keyError = kerrs[key].Error()
			}
		}
		hst := hsts[key]
		v := webSvc{
			ID:         key + ":" + strconv.Itoa(s.port),
			Port:       s.port,
			Local:      s.local,
			Name:       s.name,
			Key:        key,
			Hops:       s.hops,
			Points:     s.points,
			PointsHave: hst.Points,
			State:      hst.State,
			StateText:  hst.Text,
			Published:  hst.Published,
		}
		switch err := kerrs[key]; {
		case err == nil:
			v.Address = addrs[key]
			v.Full = addrs[key] + ":" + strconv.Itoa(s.port)
		case errors.Is(err, fs.ErrNotExist):
			v.State = "error"
			v.StateText = "ошибка: нет файла " + key + " рядом с node.conf. Положи его обратно или удали этот туннель"
		default:
			v.State = "error"
			v.StateText = "ошибка: файл " + key + " не читается"
		}
		out = append(out, v)
	}
	res := map[string]any{"services": out}
	if keyError != "" {
		res["keyError"] = keyError
	}
	webJSON(rw, http.StatusOK, res)
}

func checkSvcParams(hops, points int) string {
	if hops < 0 || hops > 6 {
		return "Длина туннеля может быть от 1 до 6."
	}
	if points < 0 || points > hsMaxPoints {
		return "Точек входа может быть от 1 до " + strconv.Itoa(hsMaxPoints) + "."
	}
	return ""
}

func (w *webServer) apiServicesAdd(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var req struct {
		Port   int    `json:"port"`
		Local  string `json:"local"`
		Name   string `json:"name"`
		Hops   int    `json:"hops"`
		Points int    `json:"points"`
		Key    string `json:"key"`
	}
	if !webDecode(rw, r, &req) {
		return
	}
	if req.Port < 0 || req.Port > 65535 {
		webError(rw, http.StatusBadRequest, "Порт на адресе должен быть числом от 1 до 65535 (или оставь поле пустым).")
		return
	}
	if msg := checkSvcParams(req.Hops, req.Points); msg != "" {
		webError(rw, http.StatusBadRequest, msg)
		return
	}
	local, err := normalizeServiceLocal(req.Local)
	if err != nil {
		webError(rw, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.Join(strings.Fields(req.Name), "-")
	if name != "" {
		if err := checkServiceName(name); err != nil {
			webError(rw, http.StatusBadRequest, "Название: "+err.Error()+".")
			return
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "Не удалось прочитать node.conf: "+err.Error())
		return
	}
	if len(base.services) >= maxServices {
		webError(rw, http.StatusBadRequest, "Серверных туннелей уже "+strconv.Itoa(maxServices)+", это предел. Удали ненужный.")
		return
	}
	keys := map[string]bool{}
	for _, s := range base.services {
		keys[svcKey(s)] = true
	}
	port := req.Port
	key := strings.TrimSpace(req.Key)
	existing := key != ""
	var sk *serviceKeys
	if existing {
		if !keys[key] {
			webError(rw, http.StatusBadRequest, "Адреса из файла "+key+" нет в списке. Обнови страницу.")
			return
		}
		used := map[int]bool{}
		for _, s := range base.services {
			if svcKey(s) == key {
				used[s.port] = true
				req.Hops, req.Points = s.hops, s.points
			}
		}
		if port == 0 {
			port = defaultServicePort
			for used[port] {
				port++
			}
			if port > 65535 {
				webError(rw, http.StatusBadRequest, "Свободных портов на этом адресе не осталось.")
				return
			}
		} else if used[port] {
			webError(rw, http.StatusBadRequest, "Порт "+strconv.Itoa(port)+" на этом адресе уже занят. Выбери другой или оставь поле пустым.")
			return
		}
		sk, err = loadService(w.keyFile(key))
		if err != nil {
			webError(rw, http.StatusInternalServerError, "Файл ключа "+key+" не читается: "+err.Error()+".")
			return
		}
	} else {
		if len(keys) >= maxServiceKeys {
			webError(rw, http.StatusBadRequest, "Адресов уже "+strconv.Itoa(maxServiceKeys)+", это предел. Удали ненужный туннель или повесь порт на существующий адрес.")
			return
		}
		if req.Hops == 0 {
			req.Hops = base.serviceHops
			if req.Hops < 1 {
				req.Hops = hsDefaultHops
			}
		}
		if req.Points == 0 {
			req.Points = hsDefaultPoints
		}
		if port == 0 {
			port = defaultServicePort
		}

		for i := 2; i < 1000; i++ {
			cand := fmt.Sprintf("service-%d.key", i)
			if keys[cand] {
				continue
			}
			if _, err := os.Stat(w.keyFile(cand)); err == nil {
				continue
			}
			key = cand
			break
		}
		if key == "" {
			webError(rw, http.StatusInternalServerError, "Не нашлось свободного имени для файла ключа. Убери ненужные service-N.key рядом с node.conf.")
			return
		}
		sk, err = loadOrCreateService(w.keyFile(key))
		if err != nil {
			webError(rw, http.StatusInternalServerError, "Файл ключа "+key+" не создался: "+err.Error()+". Проверь, что в папке с node.conf можно создавать файлы.")
			return
		}
	}

	sv := serviceCfg{port: port, local: local, name: name, key: key, hops: req.Hops, points: req.Points}
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		c.services = append(c.services, sv)
		return nil
	})
	if err != nil {
		if !existing {
			os.Remove(w.keyFile(key))
		}
		webError(rw, http.StatusInternalServerError, "Туннель не сохранился: "+err.Error())
		return
	}
	w.svcs = saved.services
	w.n.setServices(saved.services)

	addr := hsAddress(sk.edPub)
	res := map[string]any{"ok": true, "id": key + ":" + strconv.Itoa(port), "port": port, "address": addr, "key": key}
	if ap, err := netip.ParseAddrPort(local); err == nil && !ap.Addr().IsLoopback() {
		res["warn"] = "Сервис на другой машине (" + local + "): убедись, что ей можно доверять и что соединение до неё безопасно."
	}
	webJSON(rw, http.StatusOK, res)
}

var errNoService = errors.New("нет такого серверного туннеля")

func (w *webServer) apiServicesRemove(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !webDecode(rw, r, &req) {
		return
	}
	key, port, ok := splitSvcID(req.ID)
	if !ok {
		webError(rw, http.StatusBadRequest, "Не понял, какой туннель убрать: id должен быть вида service-2.key:80.")
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "Не удалось прочитать node.conf: "+err.Error())
		return
	}
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		var keep []serviceCfg
		found := false
		for _, s := range c.services {
			if svcKey(s) == key && s.port == port {
				found = true
			} else {
				keep = append(keep, s)
			}
		}
		if !found {
			return errNoService
		}
		c.services = keep
		return nil
	})
	if err != nil {
		if errors.Is(err, errNoService) {
			webError(rw, http.StatusBadRequest, "Серверного туннеля "+req.ID+" нет. Обнови страницу.")
		} else {
			webError(rw, http.StatusInternalServerError, "Не удалось убрать туннель: "+err.Error())
		}
		return
	}
	w.svcs = saved.services
	w.n.setServices(saved.services)
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *webServer) apiServicesUpdate(rw http.ResponseWriter, r *http.Request) {
	if !webMethod(rw, r, http.MethodPost) {
		return
	}
	var req struct {
		ID     string `json:"id"`
		Hops   int    `json:"hops"`
		Points int    `json:"points"`
	}
	if !webDecode(rw, r, &req) {
		return
	}
	key, port, ok := splitSvcID(req.ID)
	if !ok {
		webError(rw, http.StatusBadRequest, "Не понял, какой туннель менять: id должен быть вида service-2.key:80.")
		return
	}
	if req.Hops < 1 || req.Hops > 6 {
		webError(rw, http.StatusBadRequest, "Длина туннеля может быть от 1 до 6.")
		return
	}
	if req.Points < 1 || req.Points > hsMaxPoints {
		webError(rw, http.StatusBadRequest, "Точек входа может быть от 1 до "+strconv.Itoa(hsMaxPoints)+".")
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	base, err := loadConfig(w.confAbs)
	if err != nil {
		webError(rw, http.StatusInternalServerError, "Не удалось прочитать node.conf: "+err.Error())
		return
	}
	saved, err := commitConfig(w.confAbs, base, func(c *nodeConfig) error {
		found := false
		for i := range c.services {
			if svcKey(c.services[i]) == key {
				c.services[i].hops = req.Hops
				c.services[i].points = req.Points
				if c.services[i].port == port {
					found = true
				}
			}
		}
		if !found {
			return errNoService
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errNoService) {
			webError(rw, http.StatusBadRequest, "Серверного туннеля "+req.ID+" нет. Обнови страницу.")
		} else {
			webError(rw, http.StatusInternalServerError, "Настройка не сохранилась: "+err.Error())
		}
		return
	}
	w.svcs = saved.services
	w.n.setServices(saved.services)
	webJSON(rw, http.StatusOK, map[string]any{"ok": true})
}
