package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEncryptedSMTP(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, mode := range []string{"tls", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			m := mailbox{Sender: "from@example.org", Auth: "secret", MailSettings: MailSettings{Host: "127.0.0.1", Username: "user", Security: mode}}
			done := make(chan error, 1)
			go func() {
				conn, e := net.Dial("tcp", ln.Addr().String())
				if e != nil {
					done <- e
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				done <- smtpSession(conn, &tls.Config{RootCAs: roots, ServerName: m.Host}, m, "to@example.org", "123456")
			}()
			c, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			var rd *bufio.Reader
			send := func(msg string) { fmt.Fprint(c, msg+"\r\n") }
			expect := func(prefix string) {
				s, err := rd.ReadString('\n')
				if err != nil || !strings.HasPrefix(s, prefix) {
					t.Fatalf("wanted %s got %q %v", prefix, s, err)
				}
			}
			if mode == "starttls" {
				rd = bufio.NewReader(c)
				send("220 test")
				expect("EHLO")
				send("250-test\r\n250 STARTTLS")
				expect("STARTTLS")
				send("220 ready")
			}
			c = tls.Server(c, server.TLS)
			rd = bufio.NewReader(c)
			if mode == "tls" {
				send("220 test")
			}
			expect("EHLO")
			if mode == "tls" {
				send("250-test\r\n250 AUTH LOGIN")
				expect("AUTH LOGIN")
				send("334 VXNlcm5hbWU6")
				expect("dXNlcg==")
				send("334 UGFzc3dvcmQ6")
				expect("c2VjcmV0")
			} else {
				send("250-test\r\n250 AUTH PLAIN")
				expect("AUTH PLAIN AHVzZXIAc2VjcmV0")
			}
			send("235 OK")
			expect("MAIL FROM:<from@example.org>")
			send("250 OK")
			expect("RCPT TO:<to@example.org>")
			send("250 OK")
			expect("DATA")
			send("354 OK")
			for {
				line, e := rd.ReadString('\n')
				if e != nil {
					t.Fatal(e)
				}
				if line == "\r\n" {
					break
				}
			}
			expect("MTIzNDU2")
			expect(".")
			send("250 OK")
			if e := <-done; e != nil {
				t.Fatal(e)
			}
		})
	}
}
