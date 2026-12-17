// Independent DNSSEC oracle and bounded loopback load generator.
package main

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	dc "github.com/AdguardTeam/dnscrypt"
	"github.com/ameshkov/dnsstamps"
	"github.com/miekg/dns"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func main() {
	if os.Args[1] == "large" {
		large()
		return
	}
	if os.Args[1] == "measure" {
		measure()
		return
	}
	addr := netip.MustParseAddrPort(os.Args[2])
	if !addr.Addr().IsLoopback() {
		log.Fatal("loopback only")
	}
	cfg, err := dc.GenerateResolverConfig("2.dnscrypt-cert.example.test", nil, time.Hour)
	check(err)
	if os.Args[1] == "chacha" {
		cfg.ESVersion = dc.XChacha20Poly1305
	}
	cert, err := cfg.NewCert()
	check(err)
	root := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 60}, Flags: 257, Protocol: 3, Algorithm: dns.ED25519}
	sk, err := root.Generate(256)
	check(err)
	for _, proto := range []dc.Proto{dc.ProtoUDP, dc.ProtoTCP} {
		handler := dc.HandlerFunc(func(ctx context.Context, w dc.ResponseWriter, q *dns.Msg) error {
			a := new(dns.Msg).SetReply(q)
			question := q.Question[0]
			host, _, err := net.SplitHostPort(w.RemoteAddr().String())
			check(err)
			fmt.Println(host, proto, question.Name, question.Qtype, q.CheckingDisabled, q.IsEdns0() != nil && q.IsEdns0().Do())
			a.Authoritative = true
			a.RecursionAvailable = true
			if proto == dc.ProtoUDP && os.Args[3] == "retry" {
				a.Truncated = true
				return w.WriteMsg(ctx, a)
			}
			if question.Qtype == dns.TypeDNSKEY && question.Name == "." {
				a.Answer = []dns.RR{root}
			} else if question.Name == "large." && question.Qtype == dns.TypeA {
				for i := 1; i <= 48; i++ {
					rr, err := dns.NewRR(fmt.Sprintf("large. 60 IN A 192.0.2.%d", i))
					check(err)
					a.Answer = append(a.Answer, rr)
				}
			} else if question.Qtype == dns.TypeA {
				rr, err := dns.NewRR(question.Name + " 60 IN A 192.0.2.9")
				check(err)
				a.Answer = []dns.RR{rr}
			} else {
				a.Rcode = dns.RcodeNameError
				return w.WriteMsg(ctx, a)
			}
			sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: 60}, KeyTag: root.KeyTag(), SignerName: ".", Algorithm: dns.ED25519, Inception: uint32(time.Now().Unix() - 30), Expiration: uint32(time.Now().Unix() + 3600)}
			check(sig.Sign(sk.(crypto.Signer), a.Answer))
			if question.Name == "bogus." {
				rr, err := dns.NewRR("bogus. 60 IN A 192.0.2.10")
				check(err)
				a.Answer = []dns.RR{rr}
			}
			a.Answer = append(a.Answer, sig)
			return w.WriteMsg(ctx, a)
		})
		srv, err := dc.NewServer(&dc.ServerConfig{Addr: addr, Proto: proto, ProviderName: cfg.ProviderName, ResolverCert: cert, Handler: handler, UDPSize: 4096})
		check(err)
		check(srv.Start(context.Background()))
	}
	stamp, err := cfg.CreateStamp(addr.String())
	check(err)
	fmt.Println(root.PublicKey, stamp.String())
	var b [1]byte
	os.Stdin.Read(b[:])
}

func measure() {
	stamp, err := dnsstamps.NewServerStampFromString(os.Args[2])
	check(err)
	if !netip.MustParseAddrPort(stamp.ServerAddrStr).Addr().IsLoopback() {
		log.Fatal("loopback only")
	}
	proto, err := dc.ProtoFromString(os.Args[3])
	check(err)
	c := dc.NewClient(&dc.ClientConfig{Proto: proto, UDPSize: 4096})
	dial := func() *dc.ResolverInfo {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		discovery := dc.NewClient(&dc.ClientConfig{Proto: dc.ProtoUDP, UDPSize: 4096})
		info, err := discovery.DialContext(ctx, os.Args[2])
		check(err)
		return info
	}
	var info *dc.ResolverInfo
	viaProxy := len(os.Args) == 5
	if viaProxy {
		if !netip.MustParseAddrPort(os.Args[4]).Addr().IsLoopback() {
			log.Fatal("loopback only")
		}
	} else {
		info = dial()
	}
	run := func(name string, workers, count int) {
		times := make(chan int64, workers*count)
		var wg sync.WaitGroup
		var lock sync.Mutex
		failures := map[string]int{}
		start := time.Now()
		for range workers {
			wg.Go(func() {
				for range count {
					begin := time.Now()
					session := info
					if name == "cold" {
						session = dial()
					}
					ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
					q := new(dns.Msg).SetQuestion("probe.lab.example.com.", dns.TypeA)
					var a *dns.Msg
					var err error
					if viaProxy {
						a, _, err = (&dns.Client{Net: "udp"}).ExchangeContext(ctx, q, os.Args[4])
					} else {
						a, err = c.ExchangeContext(ctx, q, session)
					}
					cancel()
					if err != nil {
						kind := "other"
						var ne net.Error
						switch {
						case errors.As(err, &ne) && ne.Timeout():
							kind = "timeout"
						case errors.Is(err, io.EOF):
							kind = "eof"
						case errors.Is(err, syscall.ECONNRESET):
							kind = "reset"
						}
						lock.Lock()
						failures[kind]++
						lock.Unlock()
						continue
					}
					if a.Id != q.Id || a.Rcode != 0 || len(a.Answer) != 1 || a.Answer[0].(*dns.A).A.String() != "192.0.2.9" {
						log.Fatal("unexpected response")
					}
					times <- time.Since(begin).Microseconds()
				}
			})
		}
		wg.Wait()
		close(times)
		elapsed := time.Since(start)
		v := []int64{}
		for t := range times {
			v = append(v, t)
		}
		if len(v) == 0 {
			log.Fatal("no successful queries")
		}
		sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
		p := func(percent int) int64 { return v[(len(v)*percent-1)/100] }
		check(json.NewEncoder(os.Stdout).Encode(map[string]any{"errors": failures, "phase": name, "workers": workers, "sent": workers * count, "lost": workers*count - len(v), "qps": int(float64(len(v)) / elapsed.Seconds()), "ms": elapsed.Milliseconds(), "p50_us": p(50), "p95_us": p(95), "p99_us": p(99)}))
	}
	if !viaProxy {
		run("cold", 1, 40)
	}
	run("warm", 1, 500)
	run("control", 4, 200)
	run("parallel", 8, 100)
	run("burst", 32, 8)
	run("recovery", 1, 150)
}

func large() {
	stamp, err := dnsstamps.NewServerStampFromString(os.Args[2])
	check(err)
	if !netip.MustParseAddrPort(stamp.ServerAddrStr).Addr().IsLoopback() {
		log.Fatal("loopback only")
	}
	q := new(dns.Msg).SetQuestion("large.", dns.TypeA)
	q.SetEdns0(1232, true)
	for _, proto := range []dc.Proto{dc.ProtoUDP, dc.ProtoTCP} {
		c := dc.NewClient(&dc.ClientConfig{Proto: proto, UDPSize: 4096})
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		info, err := c.DialContext(ctx, os.Args[2])
		check(err)
		a, err := c.ExchangeContext(ctx, q, info)
		cancel()
		check(err)
		if a.Id != q.Id || a.Rcode != 0 || len(a.Question) != 1 || a.Question[0] != q.Question[0] {
			log.Fatal("response mismatch")
		}
		if proto == dc.ProtoUDP {
			if !a.Truncated || len(a.Answer) != 0 {
				log.Fatal("expected TC")
			}
		} else {
			if a.Truncated || !a.AuthenticatedData || len(a.Answer) != 49 {
				log.Fatal("incomplete signed answer", a)
			}
			seen := map[string]bool{}
			for _, rr := range a.Answer {
				if r, ok := rr.(*dns.A); ok {
					seen[r.A.String()] = true
				}
			}
			for i := 1; i <= 48; i++ {
				if !seen[fmt.Sprintf("192.0.2.%d", i)] {
					log.Fatal("missing address")
				}
			}
			if _, ok := a.Answer[48].(*dns.RRSIG); !ok {
				log.Fatal("missing signature")
			}
		}
	}
}
