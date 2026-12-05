package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
)

func main() {
	// без аргументов - панель управления узлом
	if len(os.Args) == 1 {
		runPanel()
		return
	}

	if os.Args[1] == "reseed" {
		runReseedCmd(os.Args[2:])
		return
	}

	mode := flag.String("mode", "listen", "node (единый режим, настройки в -config), либо старые listen, dial, relay")
	configPath := flag.String("config", "", "только для node: файл конфигурации узла (listen, key, peers, announce, forward, tunnel)")
	keyPath := flag.String("key", "node.key", "путь к файлу с приватным ключом")
	peersFile := flag.String("peers", "", "файл пиров: сверху bootstrap (строки \"ip:порт ключ\", пишешь сам), после строки \"# peers\" нода хранит найденных; для dial хопы цепочки выбираются отсюда случайно (-hops)")
	addr := flag.String("addr", "", "ip:порт: для listen/relay адрес прослушивания (по умолчанию :9000), для dial адрес назначения")
	targetKeyHex := flag.String("targetkey", "", "только для dial: публичный ключ цели (hex, строка 'Публичный ключ' у неё в логе); если ключ в хендшейке другой - рвём соединение")
	allowStr := flag.String("allow", "", "только для relay: список целей через запятую (ip:порт,ip:порт), к которым релей вообще согласен подключаться; без флага релей открытый")
	forwardAddr := flag.String("forward", "", "только для listen: ip:порт локального сервиса, куда ведут потоки; без флага потоки выключены")
	localAddr := flag.String("local", "", "только для dial: локальный ip:порт, который становится TCP-потоком через цепочку (127.0.0.1:1080); без флага - чат")
	hopsN := flag.Int("hops", 2, "только для dial: сколько случайных релеев из таблицы брать в цепочку")
	poolN := flag.Int("pool", 3, "только для dial -local: сколько готовых цепочек держать в пуле")
	shapeArg := flag.String("shape", "", "профиль формы TLS-записей: пусто = встроенный, off = выключить, иначе путь к файлу со строками 'размер вес'")
	flag.Parse()

	// режим проверяем ДО загрузки ключа: опечатка не должна создавать файл ключа
	switch *mode {
	case "node", "listen", "dial", "relay":
	default:
		fmt.Println("Неправильный режим. Нужно 'node', 'listen', 'dial' или 'relay'.")
		return
	}

	// единый режим: всё остальное берёт из конфига, остальные флаги игнорирует
	if *mode == "node" {
		if *configPath == "" {
			fmt.Println("Режиму node нужен -config")
			return
		}
		if err := runNode(*configPath); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *configPath != "" {
		fmt.Println("-config работает только с -mode node")
		return
	}

	prof, shErr := loadShape(*shapeArg)
	if shErr != nil {
		fmt.Println("-shape:", shErr)
		return
	}
	shapeProf = prof

	if *mode == "dial" && *peersFile == "" {
		fmt.Println("Режиму dial нужен -peers")
		return
	}

	if *peersFile != "" && *mode == "listen" {
		fmt.Println("-peers не работает с -mode listen")
		return
	}
	var table, bootstrap []relayHop
	if *peersFile != "" {
		b, l, pErr := loadPeers(*peersFile)
		if pErr != nil {
			fmt.Println("-peers:", pErr)
			return
		}
		bootstrap = b
		table = append(append([]relayHop{}, b...), l...)
		fmt.Printf("Пиры: bootstrap %d, найденных %d\n", len(b), len(l))
	}

	if *allowStr != "" && *mode != "relay" {
		fmt.Println("-allow работает только с -mode relay")
		return
	}
	var allow map[netip.AddrPort]bool
	if *allowStr != "" {
		a, aErr := parseAllowList(*allowStr)
		if aErr != nil {
			fmt.Println("-allow:", aErr)
			return
		}
		allow = a
	}
	if *mode == "relay" && allow == nil {
		fmt.Println("Внимание: -allow не задан, релей открытый (пустит к любой цели)")
	}

	if *forwardAddr != "" && *mode != "listen" {
		fmt.Println("-forward работает только с -mode listen")
		return
	}
	if *localAddr != "" && *mode != "dial" {
		fmt.Println("-local работает только с -mode dial")
		return
	}

	if *targetKeyHex != "" && *mode != "dial" {
		fmt.Println("-targetkey работает только с -mode dial")
		return
	}
	var targetKey []byte
	if *targetKeyHex != "" {
		k, decErr := hex.DecodeString(strings.TrimSpace(*targetKeyHex))
		if decErr != nil || len(k) != keySize {
			fmt.Println("-targetkey должен быть 64 hex-символа (32 байта), как в строке 'Публичный ключ' у цели")
			return
		}
		targetKey = k
	}
	if *mode == "dial" && targetKey == nil {
		fmt.Println("Режиму dial нужен -targetkey")
		return
	}

	if *addr == "" {
		if *mode == "dial" {
			fmt.Println("Для режима dial нужен -addr ip:порт")
			return
		}
		*addr = ":9000"
	}

	var hops []relayHop
	if *mode == "dial" {
		if *hopsN < 1 {
			fmt.Println("-hops должен быть хотя бы 1")
			return
		}
		if *poolN < 1 {
			fmt.Println("-pool должен быть хотя бы 1")
			return
		}
		h, pErr := pickHops(table, *hopsN, *addr)
		if pErr != nil {
			fmt.Println("-peers:", pErr)
			return
		}
		hops = h
		for i, x := range hops {
			fmt.Printf("Хоп %d выбран: %s\n", i+1, x.addr)
		}
	}

	cs := newCipherSuite()
	staticKeypair, err := loadOrCreateKeypair(cs, *keyPath)
	if err != nil {
		log.Fatal(err)
	}

	if *mode == "relay" {
		fmt.Println("Kitezh релейный узел запущен")
	} else {
		fmt.Println("Kitezh узел запущен, режим:", *mode)
	}

	fmt.Printf("Публичный ключ: %x\n", staticKeypair.Public)

	in := newStdin()
	switch *mode {
	case "listen":
		err = runServer(cs, staticKeypair, in, *addr, *forwardAddr)
	case "dial":
		err = runClient(cs, staticKeypair, in, hops, table, *hopsN, *poolN, *addr, targetKey, *localAddr)
	case "relay":
		rt := newRoutingTable(idFromKey(staticKeypair.Public))
		for _, h := range table {
			rt.update(dhtPeer{id: idFromKey(h.key), addr: h.addr, key: h.key})
		}
		if *peersFile != "" {
			go savePeersLoop(*peersFile, rt, bootstrap)
		}
		err = runRelay(cs, staticKeypair, *addr, allow, rt)
	}

	if err != nil {
		log.Fatal(err)
	}
}
