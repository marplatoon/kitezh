package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/flynn/noise"
)

// Скрытые сервисы: ключи сервиса, адрес <b32>.b32.kitezh и подписанный дескриптор
// service.key никак не связан с node.key: ключ сервиса живёт только внутри цепочек

const (
	hsSuffix      = ".b32.kitezh"
	hsChecksumTag = ".b32.kitezh checksum"
	hsSigTag      = "kitezh hs descriptor v1"
	hsXKeyTag     = "kitezh hs x25519 v1"

	tokenSize     = 16 // метка точки входа и одноразовые токены встречи

	hsDescVersion = 1
	hsMaxPoints   = 5
	hsMaxDesc     = 900 // потолок: дескриптор влезает в одну relay-ячейку (relCap=994)
	hsPointSize   = 16 + 2 + keySize + tokenSize
	hsHeadSize    = 1 + keySize + 8 + 1 // версия, X25519, срок, число точек
	hsMaxAhead    = 3 * time.Hour       // дальше этого срок в будущем не принимается
)

var hsB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// serviceKeys: ed25519 (адрес и подпись) и отдельный X25519 (сквозной хендшейк)
// Оба детерминированно выводятся из 32-байтного seed в service.key
type serviceKeys struct {
	edPriv ed25519.PrivateKey
	edPub  ed25519.PublicKey
	x      noise.DHKey
}

func serviceKeysFromSeed(seed []byte) (*serviceKeys, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("service.key повреждён: %d байт вместо %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	h := sha256.New()
	h.Write([]byte(hsXKeyTag))
	h.Write(seed)
	x, err := keypairFromPrivate(h.Sum(nil))
	if err != nil {
		return nil, err
	}
	return &serviceKeys{
		edPriv: priv,
		edPub:  priv.Public().(ed25519.PublicKey),
		x:      x,
	}, nil
}

// loadOrCreateService читает service.key или создаёт новый seed и сохраняет его
func loadOrCreateService(path string) (*serviceKeys, error) {
	seed, err := os.ReadFile(path)
	switch {
	case err == nil:
		return serviceKeysFromSeed(seed)
	case errors.Is(err, fs.ErrNotExist):
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := saveKey(path, seed); err != nil {
			return nil, err
		}
		return serviceKeysFromSeed(seed)
	default:
		return nil, err
	}
}

// loadService: только читает, не создаёт
func loadService(path string) (*serviceKeys, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return serviceKeysFromSeed(seed)
}

// --- адрес ---

func hsChecksum(pub []byte) []byte {
	h := sha256.New()
	h.Write([]byte(hsChecksumTag))
	h.Write(pub)
	return h.Sum(nil)[:2]
}

// hsAddress: base32(pub || checksum[2]) строчными + ".b32.kitezh" (55 символов + суффикс)
func hsAddress(pub ed25519.PublicKey) string {
	raw := append(append([]byte{}, pub...), hsChecksum(pub)...)
	return strings.ToLower(hsB32.EncodeToString(raw)) + hsSuffix
}

// parseHsAddress проверяет суффикс, длину и контрольную сумму, возвращает ed25519 pubkey
func parseHsAddress(addr string) (ed25519.PublicKey, error) {
	s := strings.ToLower(strings.TrimSpace(addr))
	if !strings.HasSuffix(s, hsSuffix) {
		return nil, fmt.Errorf("адрес должен оканчиваться на %s", hsSuffix)
	}
	s = strings.TrimSuffix(s, hsSuffix)
	raw, err := hsB32.DecodeString(strings.ToUpper(s))
	if err != nil {
		return nil, fmt.Errorf("адрес: не base32: %v", err)
	}
	if len(raw) != ed25519.PublicKeySize+2 {
		return nil, fmt.Errorf("адрес: %d байт вместо %d", len(raw), ed25519.PublicKeySize+2)
	}
	pub := raw[:ed25519.PublicKeySize]
	if !bytes.Equal(raw[ed25519.PublicKeySize:], hsChecksum(pub)) {
		return nil, errors.New("адрес: контрольная сумма не сошлась (опечатка?)")
	}
	return ed25519.PublicKey(append([]byte{}, pub...)), nil
}

// hsStoreKey: sha256(pub) - ключ для хранения дескриптора в relay-ячейке
func hsStoreKey(pub ed25519.PublicKey) nodeID {
	return nodeID(sha256.Sum256(pub))
}

// --- дескриптор ---

// hsPoint: входная точка | addr - ip:порт релея, key - его X25519 (node.key), token - метка встречи
type hsPoint struct {
	addr  string
	key   []byte
	token []byte
}

type hsDescriptor struct {
	xkey    []byte // X25519-ключ сервиса (для сквозного Noise_NK)
	expires time.Time
	points  []hsPoint
	pub     ed25519.PublicKey // ed25519 сервиса: по нему проверяется подпись и сверяется адрес
}

// body: всё до подписи (версия, ключ, срок, точки, pubkey)
func (d *hsDescriptor) body() ([]byte, error) {
	if len(d.xkey) != keySize {
		return nil, errors.New("дескриптор: неверный X25519-ключ")
	}
	if len(d.pub) != ed25519.PublicKeySize {
		return nil, errors.New("дескриптор: неверный ed25519-ключ")
	}
	if len(d.points) == 0 || len(d.points) > hsMaxPoints {
		return nil, fmt.Errorf("дескриптор: точек %d, допустимо 1..%d", len(d.points), hsMaxPoints)
	}
	b := make([]byte, 0, hsHeadSize+len(d.points)*hsPointSize+ed25519.PublicKeySize+ed25519.SignatureSize)
	b = append(b, hsDescVersion)
	b = append(b, d.xkey...)
	b = binary.BigEndian.AppendUint64(b, uint64(d.expires.Unix()))
	b = append(b, byte(len(d.points)))
	for _, p := range d.points {
		ap, err := netip.ParseAddrPort(p.addr)
		if err != nil {
			return nil, fmt.Errorf("дескриптор: адрес точки %q: %v", p.addr, err)
		}
		if len(p.key) != keySize || len(p.token) != tokenSize {
			return nil, errors.New("дескриптор: неверный ключ или токен точки")
		}
		a16 := ap.Addr().As16()
		b = append(b, a16[:]...)
		b = binary.BigEndian.AppendUint16(b, ap.Port())
		b = append(b, p.key...)
		b = append(b, p.token...)
	}
	b = append(b, d.pub...)
	return b, nil
}

func hsSigInput(body []byte) []byte {
	return append([]byte(hsSigTag), body...)
}

// encode подписывает дескриптор ключом сервиса
func (d *hsDescriptor) encode(sk *serviceKeys) ([]byte, error) {
	if !bytes.Equal(d.pub, sk.edPub) {
		return nil, errors.New("дескриптор: pubkey не совпадает с ключом сервиса")
	}
	b, err := d.body()
	if err != nil {
		return nil, err
	}
	b = append(b, ed25519.Sign(sk.edPriv, hsSigInput(b))...)
	if len(b) > hsMaxDesc {
		return nil, fmt.Errorf("дескриптор: %d байт, потолок %d", len(b), hsMaxDesc)
	}
	return b, nil
}

// parseHsDescriptor разбирает и проверяет подпись
func parseHsDescriptor(b []byte) (*hsDescriptor, error) {
	if len(b) > hsMaxDesc {
		return nil, fmt.Errorf("дескриптор: %d байт, потолок %d", len(b), hsMaxDesc)
	}
	if len(b) < hsHeadSize+ed25519.PublicKeySize+ed25519.SignatureSize {
		return nil, errors.New("дескриптор: слишком короткий")
	}
	if b[0] != hsDescVersion {
		return nil, fmt.Errorf("дескриптор: версия %d не поддерживается", b[0])
	}
	d := &hsDescriptor{}
	d.xkey = append([]byte{}, b[1:1+keySize]...)
	d.expires = time.Unix(int64(binary.BigEndian.Uint64(b[1+keySize:])), 0)
	cnt := int(b[1+keySize+8])
	if cnt == 0 || cnt > hsMaxPoints {
		return nil, fmt.Errorf("дескриптор: точек %d, допустимо 1..%d", cnt, hsMaxPoints)
	}
	want := hsHeadSize + cnt*hsPointSize + ed25519.PublicKeySize + ed25519.SignatureSize
	if len(b) != want {
		return nil, fmt.Errorf("дескриптор: длина %d, ожидалось %d", len(b), want)
	}
	off := hsHeadSize
	for i := 0; i < cnt; i++ {
		var a16 [16]byte
		copy(a16[:], b[off:off+16])
		port := binary.BigEndian.Uint16(b[off+16:])
		ap := netip.AddrPortFrom(netip.AddrFrom16(a16).Unmap(), port)
		d.points = append(d.points, hsPoint{
			addr:  ap.String(),
			key:   append([]byte{}, b[off+18:off+18+keySize]...),
			token: append([]byte{}, b[off+18+keySize:off+hsPointSize]...),
		})
		off += hsPointSize
	}
	d.pub = ed25519.PublicKey(append([]byte{}, b[off:off+ed25519.PublicKeySize]...))
	off += ed25519.PublicKeySize
	if !ed25519.Verify(d.pub, hsSigInput(b[:off]), b[off:]) {
		return nil, errors.New("дескриптор: подпись неверна")
	}
	return d, nil
}

// checkTime: проверяет срок дескриптора
func (d *hsDescriptor) checkTime(now time.Time) error {
	if !d.expires.After(now) {
		return errors.New("дескриптор: срок истёк")
	}
	if d.expires.After(now.Add(hsMaxAhead)) {
		return errors.New("дескриптор: срок слишком далеко в будущем")
	}
	return nil
}

// forAddress: проверяет, что дескриптор соответствует адресу
func (d *hsDescriptor) forAddress(addr string) error {
	pub, err := parseHsAddress(addr)
	if err != nil {
		return err
	}
	if !bytes.Equal(pub, d.pub) {
		return errors.New("дескриптор: ключ не соответствует адресу")
	}
	return nil
}
