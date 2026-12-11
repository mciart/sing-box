package dns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func makeHTTPSRecord(name string, values ...dns.SVCBKeyValue) *dns.HTTPS {
	return &dns.HTTPS{
		SVCB: dns.SVCB{
			Hdr: dns.RR_Header{
				Name:   name,
				Rrtype: dns.TypeHTTPS,
				Class:  dns.ClassINET,
				Ttl:    300,
			},
			Priority: 1,
			Target:   ".",
			Value:    values,
		},
	}
}

func makeSVCBRecord(name string, values ...dns.SVCBKeyValue) *dns.SVCB {
	return &dns.SVCB{
		Hdr: dns.RR_Header{
			Name:   name,
			Rrtype: dns.TypeSVCB,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		Priority: 1,
		Target:   "svc.example.com.",
		Value:    values,
	}
}

func makeARecord(name, ip string) *dns.A {
	return &dns.A{
		Hdr: dns.RR_Header{
			Name:   name,
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		A: net.ParseIP(ip).To4(),
	}
}

func makeAAAARecord(name, ip string) *dns.AAAA {
	return &dns.AAAA{
		Hdr: dns.RR_Header{
			Name:   name,
			Rrtype: dns.TypeAAAA,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		AAAA: net.ParseIP(ip).To16(),
	}
}

func makeRRSIGRecord(name string, typeCovered uint16) *dns.RRSIG {
	return &dns.RRSIG{
		Hdr: dns.RR_Header{
			Name:   name,
			Rrtype: dns.TypeRRSIG,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		TypeCovered: typeCovered,
		Algorithm:   13,
		Labels:      2,
		OrigTtl:     300,
		Expiration:  2000000000,
		Inception:   1700000000,
		KeyTag:      12345,
		SignerName:  "example.com.",
		Signature:   "AAAA",
	}
}

func TestFilterResponseHTTPSAndSVCBMandatory(t *testing.T) {
	t.Parallel()

	buildMsg := func() *dns.Msg {
		msg := &dns.Msg{
			MsgHdr: dns.MsgHdr{
				Response:          true,
				AuthenticatedData: true,
				Rcode:             dns.RcodeSuccess,
			},
			Question: []dns.Question{{Name: "example.com.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}},
			Answer: []dns.RR{
				makeHTTPSRecord("example.com.",
					&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_ALPN, dns.SVCB_IPV4HINT}},
					&dns.SVCBAlpn{Alpn: []string{"h3", "h2"}},
					&dns.SVCBPort{Port: 443},
					&dns.SVCBECHConfig{ECH: []byte{1, 2, 3, 4}},
					&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1").To4()}},
					&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2606:4700::1")}},
				),
				makeRRSIGRecord("example.com.", dns.TypeHTTPS),
				makeRRSIGRecord("example.com.", dns.TypeCNAME),
			},
			Extra: []dns.RR{
				makeARecord("example.com.", "1.1.1.1"),
				makeAAAARecord("example.com.", "2606:4700::1"),
				makeRRSIGRecord("example.com.", dns.TypeA),
				makeRRSIGRecord("example.com.", dns.TypeAAAA),
			},
		}
		msg.SetEdns0(4096, true)
		return msg
	}

	// IPv6Only: strip ipv4hint, remove ipv4hint from mandatory (keeping alpn), strip Extra A, clear AD & affected RRSIGs
	v6Msg := buildMsg()
	filterResponseByStrategy(v6Msg, C.DomainStrategyIPv6Only, nil)
	require.False(t, v6Msg.AuthenticatedData)
	require.Len(t, v6Msg.Answer, 2) // HTTPS + unaffected CNAME RRSIG
	httpsRR, ok := v6Msg.Answer[0].(*dns.HTTPS)
	require.True(t, ok)
	var keys []dns.SVCBKey
	for _, kv := range httpsRR.SVCB.Value {
		keys = append(keys, kv.Key())
		if m, isMandatory := kv.(*dns.SVCBMandatory); isMandatory {
			require.Equal(t, []dns.SVCBKey{dns.SVCB_ALPN}, m.Code)
		}
	}
	require.NotContains(t, keys, dns.SVCB_IPV4HINT)
	require.Contains(t, keys, dns.SVCB_IPV6HINT)
	require.Contains(t, keys, dns.SVCB_ALPN)
	require.Contains(t, keys, dns.SVCB_PORT)
	require.Contains(t, keys, dns.SVCB_ECHCONFIG)
	require.Contains(t, keys, dns.SVCB_MANDATORY)

	// Extra: A and RRSIG(A) removed; AAAA, RRSIG(AAAA), OPT kept
	require.Len(t, v6Msg.Extra, 3)
	_, isAAAA := v6Msg.Extra[0].(*dns.AAAA)
	require.True(t, isAAAA)
	rrsigExtra, isRRSIG := v6Msg.Extra[1].(*dns.RRSIG)
	require.True(t, isRRSIG)
	require.Equal(t, dns.TypeAAAA, rrsigExtra.TypeCovered)
	_, isOPT := v6Msg.Extra[2].(*dns.OPT)
	require.True(t, isOPT)

	// Verify wire packing succeeds
	_, err := v6Msg.Pack()
	require.NoError(t, err)

	// IPv4Only: strip ipv6hint, strip Extra AAAA, keep ipv4hint & mandatory unchanged
	v4Msg := buildMsg()
	filterResponseByStrategy(v4Msg, C.DomainStrategyIPv4Only, nil)
	require.False(t, v4Msg.AuthenticatedData)
	httpsRR4 := v4Msg.Answer[0].(*dns.HTTPS)
	var keys4 []dns.SVCBKey
	for _, kv := range httpsRR4.SVCB.Value {
		keys4 = append(keys4, kv.Key())
	}
	require.Contains(t, keys4, dns.SVCB_IPV4HINT)
	require.NotContains(t, keys4, dns.SVCB_IPV6HINT)
	require.Len(t, v4Msg.Extra, 3)
	_, isA := v4Msg.Extra[0].(*dns.A)
	require.True(t, isA)
}

func TestFilterResponseSVCBAndEmptyMandatoryRemoved(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{
		MsgHdr: dns.MsgHdr{
			Response:          true,
			AuthenticatedData: true,
			Rcode:             dns.RcodeSuccess,
		},
		Question: []dns.Question{{Name: "_dns.example.com.", Qtype: dns.TypeSVCB, Qclass: dns.ClassINET}},
		Answer: []dns.RR{
			makeSVCBRecord("_dns.example.com.",
				&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_IPV6HINT}},
				&dns.SVCBAlpn{Alpn: []string{"dot"}},
				&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("9.9.9.9").To4()}},
				&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2620:fe::fe")}},
			),
			makeRRSIGRecord("_dns.example.com.", dns.TypeSVCB),
		},
	}

	filterResponseByStrategy(msg, C.DomainStrategyIPv4Only, nil)
	require.False(t, msg.AuthenticatedData)
	require.Len(t, msg.Answer, 1) // RRSIG(SVCB) removed
	svcbRR := msg.Answer[0].(*dns.SVCB)
	for _, kv := range svcbRR.Value {
		require.NotEqual(t, dns.SVCB_IPV6HINT, kv.Key())
		require.NotEqual(t, dns.SVCB_MANDATORY, kv.Key()) // empty mandatory removed per RFC 9460
	}
	require.Len(t, svcbRR.Value, 2) // alpn + ipv4hint

	_, err := msg.Pack()
	require.NoError(t, err)
}

func TestFilterResponseNoModificationPreservesDNSSEC(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{
		MsgHdr: dns.MsgHdr{
			Response:          true,
			AuthenticatedData: true,
			Rcode:             dns.RcodeSuccess,
		},
		Question: []dns.Question{{Name: "example.com.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}},
		Answer: []dns.RR{
			makeHTTPSRecord("example.com.",
				&dns.SVCBAlpn{Alpn: []string{"h3"}},
				&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2606:4700::1")}},
			),
			makeRRSIGRecord("example.com.", dns.TypeHTTPS),
		},
		Extra: []dns.RR{
			makeAAAARecord("example.com.", "2606:4700::1"),
		},
	}

	filterResponseByStrategy(msg, C.DomainStrategyIPv6Only, nil)
	require.True(t, msg.AuthenticatedData)
	require.Len(t, msg.Answer, 2)
	require.Len(t, msg.Extra, 1)
}

func TestFilterResponseSRVExtraAndANYAnswer(t *testing.T) {
	t.Parallel()

	// SRV query with A + AAAA glue in Extra
	srvMsg := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Response: true, AuthenticatedData: true, Rcode: dns.RcodeSuccess},
		Question: []dns.Question{{Name: "_http._tcp.example.com.", Qtype: dns.TypeSRV, Qclass: dns.ClassINET}},
		Answer: []dns.RR{
			&dns.SRV{
				Hdr:    dns.RR_Header{Name: "_http._tcp.example.com.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 300},
				Port:   443,
				Target: "srv.example.com.",
			},
		},
		Extra: []dns.RR{
			makeARecord("srv.example.com.", "192.0.2.1"),
			makeAAAARecord("srv.example.com.", "2001:db8::1"),
		},
	}
	filterResponseByStrategy(srvMsg, C.DomainStrategyIPv6Only, nil)
	require.False(t, srvMsg.AuthenticatedData)
	require.Len(t, srvMsg.Answer, 1)
	require.Len(t, srvMsg.Extra, 1)
	_, ok := srvMsg.Extra[0].(*dns.AAAA)
	require.True(t, ok)

	// ANY query returning both A and AAAA in Answer
	anyMsg := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Response: true, Rcode: dns.RcodeSuccess},
		Question: []dns.Question{{Name: "example.com.", Qtype: dns.TypeANY, Qclass: dns.ClassINET}},
		Answer: []dns.RR{
			makeARecord("example.com.", "192.0.2.1"),
			makeAAAARecord("example.com.", "2001:db8::1"),
		},
	}
	filterResponseByStrategy(anyMsg, C.DomainStrategyIPv4Only, nil)
	require.Len(t, anyMsg.Answer, 1)
	_, ok = anyMsg.Answer[0].(*dns.A)
	require.True(t, ok)
}

type stubStrategyTransport struct {
	tag   string
	calls atomic.Int32
	build func(req *dns.Msg) *dns.Msg
}

func (s *stubStrategyTransport) Type() string                                 { return "stub" }
func (s *stubStrategyTransport) Tag() string                                  { return s.tag }
func (s *stubStrategyTransport) Dependencies() []string                       { return nil }
func (s *stubStrategyTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (s *stubStrategyTransport) Reset()                                    {}
func (s *stubStrategyTransport) Exchange(ctx context.Context, message *dns.Msg) (*dns.Msg, error) {
	s.calls.Add(1)
	return s.build(message), nil
}
func (s *stubStrategyTransport) ExchangeAsync(ctx context.Context, message *dns.Msg, callback func(*dns.Msg, error)) {
	resp, err := s.Exchange(ctx, message)
	callback(resp, err)
}

func TestClientCacheIsolationAcrossStrategies(t *testing.T) {
	t.Parallel()

	transport := &stubStrategyTransport{
		tag: "upstream",
		build: func(req *dns.Msg) *dns.Msg {
			return &dns.Msg{
				MsgHdr: dns.MsgHdr{
					Id:                req.Id,
					Response:          true,
					AuthenticatedData: true,
					Rcode:             dns.RcodeSuccess,
				},
				Question: req.Question,
				Answer: []dns.RR{
					makeHTTPSRecord("example.com.",
						&dns.SVCBAlpn{Alpn: []string{"h3"}},
						&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1").To4()}},
						&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2606:4700::1")}},
					),
				},
				Extra: []dns.RR{
					makeARecord("example.com.", "1.1.1.1"),
					makeAAAARecord("example.com.", "2606:4700::1"),
				},
			}
		},
	}

	client := NewClient(ClientOptions{Context: t.Context()})
	query := func(strategy C.DomainStrategy) *dns.Msg {
		req := &dns.Msg{
			MsgHdr:   dns.MsgHdr{Id: 1, RecursionDesired: true},
			Question: []dns.Question{{Name: "example.com.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}},
		}
		resp, err := client.Exchange(t.Context(), transport, req, adapter.DNSQueryOptions{Strategy: strategy}, nil)
		require.NoError(t, err)
		return resp
	}

	// 1st query: IPv4Only populates cache with unfiltered response, returns IPv4-only filtered response
	respV4 := query(C.DomainStrategyIPv4Only)
	require.Equal(t, int32(1), transport.calls.Load())
	httpsV4 := respV4.Answer[0].(*dns.HTTPS)
	require.Len(t, httpsV4.SVCB.Value, 2) // alpn + ipv4hint
	require.Len(t, respV4.Extra, 1)
	_, isA := respV4.Extra[0].(*dns.A)
	require.True(t, isA)

	// 2nd query: IPv6Only hits the SAME cache, returns IPv6-only filtered response (cache was NOT polluted by IPv4Only!)
	respV6 := query(C.DomainStrategyIPv6Only)
	require.Equal(t, int32(1), transport.calls.Load())
	httpsV6 := respV6.Answer[0].(*dns.HTTPS)
	require.Len(t, httpsV6.SVCB.Value, 2) // alpn + ipv6hint
	require.Equal(t, dns.SVCB_IPV6HINT, httpsV6.SVCB.Value[1].Key())
	require.Len(t, respV6.Extra, 1)
	_, isAAAA := respV6.Extra[0].(*dns.AAAA)
	require.True(t, isAAAA)

	// 3rd query: AsIS hits the SAME cache, returns full unfiltered response with AD=true intact
	respAll := query(C.DomainStrategyAsIS)
	require.Equal(t, int32(1), transport.calls.Load())
	require.True(t, respAll.AuthenticatedData)
	httpsAll := respAll.Answer[0].(*dns.HTTPS)
	require.Len(t, httpsAll.SVCB.Value, 3) // alpn + ipv4hint + ipv6hint
	require.Len(t, respAll.Extra, 2)
}

func TestResponseCheckerSeesFilteredAddresses(t *testing.T) {
	t.Parallel()

	transport := &stubStrategyTransport{
		tag: "upstream",
		build: func(req *dns.Msg) *dns.Msg {
			return &dns.Msg{
				MsgHdr:   dns.MsgHdr{Id: req.Id, Response: true, Rcode: dns.RcodeSuccess},
				Question: req.Question,
				Answer: []dns.RR{
					makeHTTPSRecord("example.com.",
						&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1").To4()}},
						&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2606:4700::1")}},
					),
				},
			}
		},
	}

	client := NewClient(ClientOptions{Context: t.Context()})
	req := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Id: 1, RecursionDesired: true},
		Question: []dns.Question{{Name: "example.com.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}},
	}
	checker := func(resp *dns.Msg) bool {
		addrs := adapter.DNSResponseAddresses(resp)
		return len(addrs) == 1 && addrs[0].Is4()
	}

	// Cache miss: checker sees only IPv4 hint
	_, err := client.Exchange(t.Context(), transport, req.Copy(), adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}, checker)
	require.NoError(t, err)

	// Cache hit: checker still sees only IPv4 hint
	_, err = client.Exchange(t.Context(), transport, req.Copy(), adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}, checker)
	require.NoError(t, err)
	require.Equal(t, int32(1), transport.calls.Load())

	// Cache hit with AsIS: unfiltered cache entry still contains both IPv4 and IPv6 hints
	respAll, err := client.Exchange(t.Context(), transport, req.Copy(), adapter.DNSQueryOptions{Strategy: C.DomainStrategyAsIS}, nil)
	require.NoError(t, err)
	require.Len(t, adapter.DNSResponseAddresses(respAll), 2)
}

func TestApplyStrategyToRespondedMessage(t *testing.T) {
	t.Parallel()

	router := &Router{}
	reqHTTPS := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Id: 42},
		Question: []dns.Question{{Name: "example.com.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}},
	}
	raw := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Id: 42, Response: true, AuthenticatedData: true, Rcode: dns.RcodeSuccess},
		Question: reqHTTPS.Question,
		Answer: []dns.RR{
			makeHTTPSRecord("example.com.",
				&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1").To4()}},
				&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2606:4700::1")}},
			),
		},
	}

	filtered := router.applyStrategyToRespondedMessage(t.Context(), nil, reqHTTPS, raw, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv6Only})
	require.False(t, filtered.AuthenticatedData)
	require.Len(t, filtered.Answer[0].(*dns.HTTPS).SVCB.Value, 1)
	require.Equal(t, dns.SVCB_IPV6HINT, filtered.Answer[0].(*dns.HTTPS).SVCB.Value[0].Key())
	// Original evaluated response is untouched
	require.True(t, raw.AuthenticatedData)
	require.Len(t, raw.Answer[0].(*dns.HTTPS).SVCB.Value, 2)

	// Query for A with ipv6_only strategy set after evaluate returns empty NOERROR
	reqA := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Id: 43},
		Question: []dns.Question{{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}},
	}
	rawA := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Id: 43, Response: true, Rcode: dns.RcodeSuccess},
		Question: reqA.Question,
		Answer:   []dns.RR{makeARecord("example.com.", "1.1.1.1")},
	}
	filteredA := router.applyStrategyToRespondedMessage(t.Context(), nil, reqA, rawA, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv6Only})
	require.Equal(t, dns.RcodeSuccess, filteredA.Rcode)
	require.Empty(t, filteredA.Answer)
}

func TestPreferIPv4AndPreferIPv6AddressQueries(t *testing.T) {
	t.Parallel()

	transport := &stubStrategyTransport{
		tag: "upstream",
		build: func(req *dns.Msg) *dns.Msg {
			q := req.Question[0]
			resp := &dns.Msg{
				MsgHdr:   dns.MsgHdr{Id: req.Id, Response: true, Rcode: dns.RcodeSuccess},
				Question: req.Question,
			}
			switch q.Name {
			case "dual.example.com.":
				if q.Qtype == dns.TypeA {
					resp.Answer = []dns.RR{makeARecord(q.Name, "1.1.1.1")}
				} else if q.Qtype == dns.TypeAAAA {
					resp.Answer = []dns.RR{makeAAAARecord(q.Name, "2606:4700::1")}
				}
			case "v4only.example.com.":
				if q.Qtype == dns.TypeA {
					resp.Answer = []dns.RR{makeARecord(q.Name, "1.1.1.2")}
				}
			case "v6only.example.com.":
				if q.Qtype == dns.TypeAAAA {
					resp.Answer = []dns.RR{makeAAAARecord(q.Name, "2606:4700::2")}
				}
			}
			return resp
		},
	}

	client := NewClient(ClientOptions{Context: t.Context()})

	exchangeSync := func(name string, qtype uint16, strategy C.DomainStrategy) *dns.Msg {
		req := &dns.Msg{
			MsgHdr:   dns.MsgHdr{Id: 1, RecursionDesired: true},
			Question: []dns.Question{{Name: name, Qtype: qtype, Qclass: dns.ClassINET}},
		}
		resp, err := client.Exchange(t.Context(), transport, req, adapter.DNSQueryOptions{Strategy: strategy}, nil)
		require.NoError(t, err)
		return resp
	}

	exchangeAsync := func(name string, qtype uint16, strategy C.DomainStrategy) *dns.Msg {
		req := &dns.Msg{
			MsgHdr:   dns.MsgHdr{Id: 2, RecursionDesired: true},
			Question: []dns.Question{{Name: name, Qtype: qtype, Qclass: dns.ClassINET}},
		}
		done := make(chan *dns.Msg, 1)
		client.ExchangeAsync(t.Context(), transport, req, adapter.DNSQueryOptions{Strategy: strategy}, nil, func(resp *dns.Msg, err error) {
			require.NoError(t, err)
			done <- resp
		})
		return <-done
	}

	// Dual-stack under PreferIPv6: A is suppressed, AAAA is returned
	require.Empty(t, exchangeSync("dual.example.com.", dns.TypeA, C.DomainStrategyPreferIPv6).Answer)
	require.Empty(t, exchangeAsync("dual.example.com.", dns.TypeA, C.DomainStrategyPreferIPv6).Answer)
	require.Len(t, exchangeSync("dual.example.com.", dns.TypeAAAA, C.DomainStrategyPreferIPv6).Answer, 1)

	// IPv4-only under PreferIPv6: A falls back and returns IPv4!
	require.Len(t, exchangeSync("v4only.example.com.", dns.TypeA, C.DomainStrategyPreferIPv6).Answer, 1)
	require.Len(t, exchangeAsync("v4only.example.com.", dns.TypeA, C.DomainStrategyPreferIPv6).Answer, 1)

	// Dual-stack under PreferIPv4: AAAA is suppressed, A is returned
	require.Empty(t, exchangeSync("dual.example.com.", dns.TypeAAAA, C.DomainStrategyPreferIPv4).Answer)
	require.Empty(t, exchangeAsync("dual.example.com.", dns.TypeAAAA, C.DomainStrategyPreferIPv4).Answer)
	require.Len(t, exchangeSync("dual.example.com.", dns.TypeA, C.DomainStrategyPreferIPv4).Answer, 1)

	// IPv6-only under PreferIPv4: AAAA falls back and returns IPv6!
	require.Len(t, exchangeSync("v6only.example.com.", dns.TypeAAAA, C.DomainStrategyPreferIPv4).Answer, 1)
	require.Len(t, exchangeAsync("v6only.example.com.", dns.TypeAAAA, C.DomainStrategyPreferIPv4).Answer, 1)

	// Internal Client.Lookup still preserves fallback sorted after preferred!
	addrsV4First, err := client.Lookup(t.Context(), transport, "dual.example.com", adapter.DNSQueryOptions{Strategy: C.DomainStrategyPreferIPv4}, nil)
	require.NoError(t, err)
	require.Len(t, addrsV4First, 2)
	require.True(t, addrsV4First[0].Is4())
	require.True(t, addrsV4First[1].Is6())

	addrsV6First, err := client.Lookup(t.Context(), transport, "dual.example.com", adapter.DNSQueryOptions{Strategy: C.DomainStrategyPreferIPv6}, nil)
	require.NoError(t, err)
	require.Len(t, addrsV6First, 2)
	require.True(t, addrsV6First[0].Is6())
	require.True(t, addrsV6First[1].Is4())
}

func TestPreferStrategyHTTPSProbingAndFallback(t *testing.T) {
	t.Parallel()

	transport := &stubStrategyTransport{
		tag: "upstream",
		build: func(req *dns.Msg) *dns.Msg {
			q := req.Question[0]
			resp := &dns.Msg{
				MsgHdr:            dns.MsgHdr{Id: req.Id, Response: true, AuthenticatedData: true, Rcode: dns.RcodeSuccess},
				Question:          req.Question,
			}
			switch q.Name {
			case "dual-hint.example.com.":
				if q.Qtype == dns.TypeHTTPS {
					resp.Answer = []dns.RR{
						makeHTTPSRecord(q.Name,
							&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_ALPN, dns.SVCB_IPV4HINT}},
							&dns.SVCBAlpn{Alpn: []string{"h3"}},
							&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1").To4()}},
							&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2606:4700::1")}},
						),
						makeRRSIGRecord(q.Name, dns.TypeHTTPS),
					}
					resp.Extra = []dns.RR{
						makeARecord(q.Name, "1.1.1.1"),
						makeAAAARecord(q.Name, "2606:4700::1"),
					}
				}
			case "single-hint-dual.example.com.":
				switch q.Qtype {
				case dns.TypeHTTPS:
					// HTTPS only includes ipv4hint, but domain DOES have AAAA!
					resp.Answer = []dns.RR{
						makeHTTPSRecord(q.Name,
							&dns.SVCBAlpn{Alpn: []string{"h3"}},
							&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.3").To4()}},
						),
						makeRRSIGRecord(q.Name, dns.TypeHTTPS),
					}
					resp.Extra = []dns.RR{makeARecord(q.Name, "1.1.1.3")}
				case dns.TypeAAAA:
					resp.Answer = []dns.RR{makeAAAARecord(q.Name, "2606:4700::3")}
				}
			case "v4only-https.example.com.":
				if q.Qtype == dns.TypeHTTPS {
					resp.Answer = []dns.RR{
						makeHTTPSRecord(q.Name,
							&dns.SVCBAlpn{Alpn: []string{"h3"}},
							&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.4").To4()}},
						),
						makeRRSIGRecord(q.Name, dns.TypeHTTPS),
					}
					resp.Extra = []dns.RR{makeARecord(q.Name, "1.1.1.4")}
				}
			}
			return resp
		},
	}

	client := NewClient(ClientOptions{Context: t.Context()})

	queryHTTPS := func(name string, strategy C.DomainStrategy, async bool) *dns.Msg {
		req := &dns.Msg{
			MsgHdr:   dns.MsgHdr{Id: 10, RecursionDesired: true},
			Question: []dns.Question{{Name: name, Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}},
		}
		if !async {
			resp, err := client.Exchange(t.Context(), transport, req, adapter.DNSQueryOptions{Strategy: strategy}, nil)
			require.NoError(t, err)
			return resp
		}
		done := make(chan *dns.Msg, 1)
		client.ExchangeAsync(t.Context(), transport, req, adapter.DNSQueryOptions{Strategy: strategy}, nil, func(resp *dns.Msg, err error) {
			require.NoError(t, err)
			done <- resp
		})
		return <-done
	}

	// 1. Dual-hint record under PreferIPv6: strips ipv4hint & Extra A immediately with ZERO extra probe!
	callsBefore := transport.calls.Load()
	respDual := queryHTTPS("dual-hint.example.com.", C.DomainStrategyPreferIPv6, false)
	require.Equal(t, callsBefore+1, transport.calls.Load())
	require.False(t, respDual.AuthenticatedData)
	require.Len(t, respDual.Answer, 1) // RRSIG(HTTPS) stripped
	httpsDual := respDual.Answer[0].(*dns.HTTPS)
	for _, kv := range httpsDual.SVCB.Value {
		require.NotEqual(t, dns.SVCB_IPV4HINT, kv.Key())
		if m, ok := kv.(*dns.SVCBMandatory); ok {
			require.Equal(t, []dns.SVCBKey{dns.SVCB_ALPN}, m.Code)
		}
	}
	require.Len(t, respDual.Extra, 1)
	_, isAAAA := respDual.Extra[0].(*dns.AAAA)
	require.True(t, isAAAA)

	// Same cache entry under PreferIPv4 returns ipv4hint + Extra A!
	respDualV4 := queryHTTPS("dual-hint.example.com.", C.DomainStrategyPreferIPv4, true)
	require.Equal(t, callsBefore+1, transport.calls.Load()) // cache hit!
	httpsDualV4 := respDualV4.Answer[0].(*dns.HTTPS)
	for _, kv := range httpsDualV4.SVCB.Value {
		require.NotEqual(t, dns.SVCB_IPV6HINT, kv.Key())
	}
	require.Len(t, respDualV4.Extra, 1)
	_, isA := respDualV4.Extra[0].(*dns.A)
	require.True(t, isA)

	// 2. Single-hint HTTPS on dual-stack domain under PreferIPv6 (async + cache hit): probes AAAA -> strips ipv4hint & Extra A!
	respSingleDual := queryHTTPS("single-hint-dual.example.com.", C.DomainStrategyPreferIPv6, true)
	require.False(t, respSingleDual.AuthenticatedData)
	require.Len(t, respSingleDual.Answer[0].(*dns.HTTPS).SVCB.Value, 1) // only alpn kept
	require.Empty(t, respSingleDual.Extra)

	// Cache hit on single-hint-dual via ExchangeAsync also strips ipv4hint!
	respSingleDualCached := queryHTTPS("single-hint-dual.example.com.", C.DomainStrategyPreferIPv6, true)
	require.Len(t, respSingleDualCached.Answer[0].(*dns.HTTPS).SVCB.Value, 1)
	require.Empty(t, respSingleDualCached.Extra)

	// 3. Truly IPv4-only HTTPS under PreferIPv6: probes AAAA (empty) -> KEEPS ipv4hint, Extra A, AD=true, RRSIG!
	respV4Only := queryHTTPS("v4only-https.example.com.", C.DomainStrategyPreferIPv6, true)
	require.True(t, respV4Only.AuthenticatedData)
	require.Len(t, respV4Only.Answer, 2) // HTTPS + RRSIG preserved
	require.Len(t, respV4Only.Answer[0].(*dns.HTTPS).SVCB.Value, 2) // alpn + ipv4hint preserved
	require.Len(t, respV4Only.Extra, 1)
}

func TestPreferStrategySRVExtraPerOwner(t *testing.T) {
	t.Parallel()

	// SRV with two targets in Extra: dual.example.com (both A+AAAA) and v4only.example.com (only A)
	msg := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Response: true, AuthenticatedData: true, Rcode: dns.RcodeSuccess},
		Question: []dns.Question{{Name: "_http._tcp.example.com.", Qtype: dns.TypeSRV, Qclass: dns.ClassINET}},
		Extra: []dns.RR{
			makeARecord("dual.example.com.", "192.0.2.1"),
			makeAAAARecord("dual.example.com.", "2001:db8::1"),
			makeARecord("v4only.example.com.", "192.0.2.2"),
		},
	}
	filterResponseByStrategy(msg, C.DomainStrategyPreferIPv6, nil)
	require.False(t, msg.AuthenticatedData)
	// dual.example.com drops A (has AAAA), v4only.example.com keeps A (no AAAA)
	require.Len(t, msg.Extra, 2)
	_, ok := msg.Extra[0].(*dns.AAAA)
	require.True(t, ok)
	aRec, ok := msg.Extra[1].(*dns.A)
	require.True(t, ok)
	require.Equal(t, "v4only.example.com.", aRec.Hdr.Name)
}
