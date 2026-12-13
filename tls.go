package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

const dialTimeout = 10 * time.Second

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber:	serial,
		Subject:	pkix.Name{CommonName: "local"},
		NotBefore:	time.Now().Add(-time.Hour),
		NotAfter:	time.Now().Add(24 * time.Hour),
		KeyUsage:	x509.KeyUsageDigitalSignature,
		ExtKeyUsage:	[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func listenUTLS(addr string) (net.Listener, error) {
	cert, err := generateSelfSignedCert()
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates:	[]tls.Certificate{cert},
		MinVersion:	tls.VersionTLS13,
	}
	ln, err := listenRetry(func() (net.Listener, error) { return tls.Listen("tcp", addr, cfg) })
	if err != nil {
		return nil, err
	}
	if shapeProf == nil {
		return ln, nil
	}
	return shapedListener{ln, shapeProf}, nil
}

func dialUTLS(addr string) (net.Conn, error) {
	rawConn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, err
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		rawConn.Close()
		return nil, err
	}

	cfg := &utls.Config{
		ServerName:		host,
		InsecureSkipVerify:	true,
	}

	rawConn.SetDeadline(time.Now().Add(dialTimeout))
	uConn := utls.UClient(rawConn, cfg, utls.HelloChrome_Auto)
	if err := uConn.Handshake(); err != nil {
		rawConn.Close()
		return nil, err
	}
	rawConn.SetDeadline(time.Time{})
	if shapeProf != nil {
		return newShaped(uConn, shapeProf), nil
	}
	return uConn, nil
}
