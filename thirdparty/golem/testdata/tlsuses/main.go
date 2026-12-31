// Package main uses crypto/tls in every way golem tells apart. A line that
// ends in "//=" states the operations golem reports there; every other line
// reports none.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
)

func clients(ctx context.Context, cfg *tls.Config, raw net.Conn, quic *tls.QUICConfig, d *tls.Dialer) {
	_, _ = tls.Dial("tcp", "example.com:443", nil)                //= use role=client
	_, _ = tls.DialWithDialer(&net.Dialer{}, "tcp", "h:443", cfg) //= use role=client
	_, _ = d.Dial("tcp", "h:443")                                 //= use role=client
	_, _ = d.DialContext(ctx, "tcp", "h:443")                     //= use role=client
	_ = &http.Transport{DialTLSContext: d.DialContext}            //= use role=client
	_ = tls.Client(raw, cfg)                                      //= use role=client
	_ = tls.QUICClient(quic)                                      //= use role=client
}

func servers(cfg *tls.Config, raw net.Conn, inner net.Listener, quic *tls.QUICConfig) {
	_, _ = tls.Listen("tcp", ":443", cfg) //= use role=server
	_ = tls.NewListener(inner, cfg)       //= use role=server
	_ = tls.Server(raw, cfg)              //= use role=server
	_ = tls.QUICServer(quic)              //= use role=server
}

func drive(ctx context.Context, c *tls.Conn, q *tls.QUICConn, data []byte) {
	_ = c.Handshake()                   //= use
	_ = c.HandshakeContext(ctx)         //= use
	_, _ = c.Read(data)                 //= use
	_, _ = c.Write(data)                //= use
	_ = c.VerifyHostname("example.com") //= verify
	state := c.ConnectionState()
	_, _ = state.ExportKeyingMaterial("label", nil, 32) //= key-derivation
	_ = c.LocalAddr()
	_ = c.NetConn()
	_ = c.Close()
	_ = q.Start(ctx)                                        //= use
	_ = q.HandleData(tls.QUICEncryptionLevelInitial, data)  //= use
	_ = q.NextEvent()                                       //= use
	q.SetTransportParameters(data)                          //= use
	_ = q.SendSessionTicket(tls.QUICSessionTicketOptions{}) //= use
	_ = q.Close()
}

func sessions(cfg *tls.Config, state tls.ConnectionState, q *tls.QUICConn, client *tls.ClientSessionState, data []byte) {
	cfg.SetSessionTicketKeys([][32]byte{{1}})                //= configure
	session, _ := tls.ParseSessionState(data)                //= parse
	_, _ = session.Bytes()                                   //= use
	_, _ = cfg.EncryptTicket(state, session)                 //= encrypt
	_, _ = cfg.DecryptTicket(data, state)                    //= decrypt
	_, _ = tls.NewResumptionState(data, session)             //= use
	_, _, _ = client.ResumptionState()                       //= use
	_ = q.StoreSession(session)                              //= use
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(8) //= configure / configure settings=ClientSessionCache
}

func pairs(certPEM, keyPEM []byte) (tls.Certificate, error) {
	loaded, err := tls.LoadX509KeyPair("cert.pem", "key.pem") //= load-certificate-key-pair / parse X.509 certificate
	if err != nil {
		return tls.Certificate{}, err
	}
	loaded.OCSPStaple = nil                                    //= configure settings=OCSPStaple
	_ = tls.Certificate{Certificate: nil, PrivateKey: certPEM} //= configure settings=PrivateKey
	return tls.X509KeyPair(certPEM, keyPEM)                    //= load-certificate-key-pair / parse X.509 certificate
}

// Every way to build a configuration counts, with the settings it makes.
func configurations(cert tls.Certificate, chosen tls.ClientAuthType) {
	_ = &tls.Config{}                                                                                       //= configure
	_ = tls.Config{ServerName: "h", Certificates: []tls.Certificate{cert}}                                  //= configure settings=Certificates,ServerName
	_ = []*tls.Config{{MinVersion: tls.VersionTLS13}}                                                       //= configure settings=MinVersion
	_ = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true, RootCAs: nil} //= configure settings=ClientAuth,SessionTicketsDisabled clientAuth=RequireAndVerifyClientCert
	_ = &tls.Config{ClientAuth: chosen}                                                                     //= configure settings=ClientAuth
	_ = &tls.Config{EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{PrivateKey: []byte{1}}}}       //= configure settings=EncryptedClientHelloKeys / configure settings=PrivateKey
	_ = new(tls.Config)                                                                                     //= configure
	_ = &tls.Dialer{}                                                                                       //= configure
	var zero tls.Config                                                                                     //= configure
	zero.ClientAuth = tls.VerifyClientCertIfGiven                                                           //= configure settings=ClientAuth clientAuth=VerifyClientCertIfGiven
	zero.EncryptedClientHelloConfigList, zero.NextProtos = []byte{1}, []string{"h2"}                        //= configure settings=EncryptedClientHelloConfigList,NextProtos
	_ = zero.Clone()                                                                                        //= configure
	var none *tls.Config
	_ = none
}

// A configuration made elsewhere is used where a library takes it.
func handedOver(cfg *tls.Config, base *http.Transport) {
	_ = &http.Server{TLSConfig: cfg}                           //= configure
	_ = &http.Transport{TLSClientConfig: base.TLSClientConfig} //= configure
	base.TLSClientConfig = cfg                                 //= configure
	base.TLSClientConfig = nil
	passedOn(cfg)
	_ = local{TLSConfig: cfg}
}

type local struct{ TLSConfig *tls.Config }

func passedOn(*tls.Config) {}

func overHTTP(server *http.Server, l net.Listener) {
	_ = http.ListenAndServeTLS(":443", "cert.pem", "key.pem", nil) //= use role=server
	_ = server.ListenAndServeTLS("", "")                           //= use role=server
	_ = server.ServeTLS(l, "", "")                                 //= use role=server
	_ = http.ListenAndServe(":80", nil)
}

// The names below say nothing about a connection or a configuration.
var versionNames = map[uint16]string{tls.VersionTLS10: "old", tls.VersionTLS13: "new"}

type holder struct {
	config *tls.Config
	state  tls.ConnectionState
}

func namesOnly(h holder, r *http.Request, err error) string {
	var alert tls.AlertError
	if errors.As(err, &alert) || r.TLS != nil && r.TLS.Version >= tls.VersionTLS12 {
		return alert.Error() + tls.VersionName(r.TLS.Version) + tls.CipherSuiteName(r.TLS.CipherSuite)
	}
	if h.config.MinVersion < tls.VersionTLS12 || h.state.CurveID == tls.X25519 {
		return tls.CurveP256.String() + tls.RequireAnyClientCert.String() + versionNames[h.state.Version]
	}
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if suite.ID == tls.TLS_RSA_WITH_RC4_128_SHA {
			return suite.Name
		}
	}
	return ""
}

func supports(hello *tls.ClientHelloInfo, request *tls.CertificateRequestInfo, c *tls.Certificate) bool {
	return hello.SupportsCertificate(c) == nil && request.SupportsCertificate(c) == nil
}

func main() {}
