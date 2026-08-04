package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

var (
	// Comprehensive keyword blocklist covering main adult domains, video CDN parameters, and preview APIs
	blockedKeywords = []string{
		"porn", "adult", "xvideo", "hentai", "camgirl", "sex", "erotic",
		"redtube", "youporn", "xhamster", "xnxx", "stripchat", "chaturbate",
		"pornhub", "tube8", "spankbang", "brazzers", "eporner", "thumbzilla",
		"livejasmin", "bongacams", "onlyfans", "fansly",
	}

	// Exact domains to block immediately
	blockedDomains = map[string]bool{
		"classbooks.com.": true,
	}

	// Search engines forced into strict SafeSearch
	searchEngineSuffixes = []string{
		"google.com.", "google.co.in.", "google.co.uk.", "google.ca.",
		"bing.com.", "duckduckgo.com.", "yahoo.com.",
	}

	// Default DoH Endpoint: Free Cloudflare Family Filter (Malware + Adult Content)
	// Can be overridden via environment variable `DOH_ENDPOINT`
	defaultDoHEndpoint = "https://security.cloudflare-dns.com/dns-query"

	httpClient *http.Client
	dohURL     string
	mu         sync.RWMutex
)

func init() {
	// 1. Ensure zero hardcoded sensitive keys for GitHub safety
	dohURL = os.Getenv("DOH_ENDPOINT")
	if dohURL == "" {
		dohURL = defaultDoHEndpoint
	}

	// 2. High-performance HTTP/2 TLS Transport
	httpClient = &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			MaxIdleConns:        200,
			MaxIdleConnsPerHost: 50,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 2 * time.Second,
		},
	}
}

func main() {
	log.Println("==================================================")
	log.Println(" InvincibleBlocker - Hardened DNS-over-HTTPS Proxy")
	log.Println("==================================================")
	log.Printf("[CONFIG] Target Upstream DoH: %s\n", dohURL)

	dns.HandleFunc(".", handleDNSQuery)

	server := &dns.Server{
		Addr: "127.0.0.1:53",
		Net:  "udp",
	}

	log.Printf("[SYSTEM] Daemon listening on 127.0.0.1:53 (UDP)")
	log.Println("[INFO] Ensure network settings point DNS to 127.0.0.1")

	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("[-] FATAL: Failed to start DNS server on port 53: %v\nRun executable with Administrator / Root privileges.", err)
	}
}

func handleDNSQuery(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)

	if len(r.Question) == 0 {
		_ = w.WriteMsg(m)
		return
	}

	q := r.Question[0]
	domain := strings.ToLower(q.Name)

	// 1. Local Hard Blacklist & Keyword Filter
	if isBlocked(domain) {
		log.Printf("[BLOCKED] Intercepted prohibited domain/keyword: %s", domain)
		m.Rcode = dns.RcodeNameError // NXDOMAIN
		_ = w.WriteMsg(m)
		return
	}

	// 2. SafeSearch Override (Blocks video hover previews & explicit image search)
	if handled := enforceStrictSafeSearch(domain, w, r); handled {
		return
	}

	// 3. Encrypted DoH Resolution via Outbound HTTP POST
	rawBytes, err := r.Pack()
	if err != nil {
		log.Printf("[-] Failed to pack DNS query: %v", err)
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}

	respMsg, err := forwardDoH(rawBytes)
	if err != nil {
		log.Printf("[-] DoH upstream error for [%s]: %v", domain, err)
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}

	_ = w.WriteMsg(respMsg)
}

func isBlocked(domain string) bool {
	mu.RLock()
	defer mu.RUnlock()

	// Check exact domain map
	if blockedDomains[domain] {
		return true
	}

	// Check keyword substring across full domain
	for _, kw := range blockedKeywords {
		if strings.Contains(domain, kw) {
			return true
		}
	}
	return false
}

func enforceStrictSafeSearch(domain string, w dns.ResponseWriter, r *dns.Msg) bool {
	var targetIP string

	// Map Google domains to Google's Virtual SafeSearch IP (forcesafesearch.google.com)
	if isSearchEngine(domain, "google.") {
		targetIP = "216.239.38.120"
	} else if isSearchEngine(domain, "bing.") {
		// Map Bing to strict.bing.com
		targetIP = "204.79.197.220"
	} else if isSearchEngine(domain, "duckduckgo.") {
		// Map DuckDuckGo to safe.duckduckgo.com
		targetIP = "52.142.124.215"
	}

	if targetIP != "" {
		m := new(dns.Msg)
		m.SetReply(r)

		rr, err := dns.NewRR(fmt.Sprintf("%s 300 IN A %s", domain, targetIP))
		if err == nil {
			m.Answer = append(m.Answer, rr)
			log.Printf("[SAFESEARCH] Intercepted %s -> Routed to SafeSearch IP %s", domain, targetIP)
			_ = w.WriteMsg(m)
			return true
		}
	}
	return false
}

func isSearchEngine(domain, engine string) bool {
	return strings.Contains(domain, engine)
}

func forwardDoH(queryBytes []byte) (*dns.Msg, error) {
	req, err := http.NewRequest("POST", dohURL, bytes.NewReader(queryBytes))
	if err != nil {
		return nil, err
	}

	// RFC 8484 DNS-over-HTTPS standard headers
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("Upstream DoH HTTP Error: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	dnsResp := new(dns.Msg)
	if err := dnsResp.Unpack(body); err != nil {
		return nil, fmt.Errorf("failed to unpack upstream DNS message: %w", err)
	}

	return dnsResp, nil
}
