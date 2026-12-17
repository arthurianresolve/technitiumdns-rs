// Independent loopback-only reference, excluded from Cargo builds.
package main

import (
	"context"
	"fmt"
	dc "github.com/AdguardTeam/dnscrypt"
	"github.com/miekg/dns"
	"log"
	"net/netip"
	"os"
	"time"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func main() {
	ctx := context.Background()
	if os.Args[1] == "client" {
		for _, proto := range []dc.Proto{dc.ProtoUDP, dc.ProtoTCP} {
			c := dc.NewClient(&dc.ClientConfig{Proto: proto, UDPSize: 4096})
			deadline, cancel := context.WithTimeout(ctx, 4*time.Second)
			info, err := c.DialContext(deadline, os.Args[2])
			check(err)
			if fmt.Sprint(info.ResolverCert.Serial) != os.Args[3] {
				log.Fatal("unexpected active serial")
			}
			q := new(dns.Msg).SetQuestion(os.Args[3]+"."+string(proto)+".lab.example.com.", dns.TypeA)
			a, err := c.ExchangeContext(deadline, q, info)
			check(err)
			cancel()
			if a.Id != q.Id || !a.Response || len(a.Answer) != 1 || a.Answer[0].(*dns.A).A.String() != "192.0.2.9" {
				log.Fatal(a)
			}
			fmt.Println(proto, "ok")
		}
		return
	}
	addr := netip.MustParseAddrPort(os.Args[2])
	if !addr.Addr().IsLoopback() {
		log.Fatal("loopback required")
	}
	cfg, err := dc.GenerateResolverConfig("2.dnscrypt-cert.example.test", nil, time.Hour)
	check(err)
	if os.Args[1] == "chacha" {
		cfg.ESVersion = dc.XChacha20Poly1305
	}
	cert, err := cfg.NewCert()
	check(err)
	for _, proto := range []dc.Proto{dc.ProtoUDP, dc.ProtoTCP} {
		handler := dc.HandlerFunc(func(ctx context.Context, w dc.ResponseWriter, q *dns.Msg) error {
			a := new(dns.Msg).SetReply(q)
			fmt.Println(proto, q.Question[0].Name, w.RemoteAddr())
			if proto == dc.ProtoUDP {
				a.Truncated = true
			} else {
				rr, err := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.9")
				check(err)
				a.Answer = []dns.RR{rr}
			}
			return w.WriteMsg(ctx, a)
		})
		srv, err := dc.NewServer(&dc.ServerConfig{Addr: addr, Proto: proto, ProviderName: cfg.ProviderName, ResolverCert: cert, Handler: handler, UDPSize: 4096})
		check(err)
		check(srv.Start(ctx))
	}
	stamp, err := cfg.CreateStamp(addr.String())
	check(err)
	fmt.Println(stamp.String())
	var b [1]byte
	os.Stdin.Read(b[:])
}
