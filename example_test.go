package burrow_test

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/happydave/burrow"
)

// A configuration file, a tunnel kept up by a Redialer, and an HTTP client
// whose connections run through the tunnel's userspace network stack.
func ExampleLoadConfig() {
	cfg, ignored, err := burrow.LoadConfig("client.ovpn")
	if err != nil {
		log.Fatal(err)
	}
	for _, ig := range ignored {
		log.Printf("ignored %s (line %d): no meaning without a device", ig.Directive, ig.Line)
	}
	// Attempts from several processes on one host share a file store, so the
	// admission guard counts all of them. It lives in this user's own cache
	// directory, where no other user can create its files first.
	cache, err := os.UserCacheDir()
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Join(cache, "burrow")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatal(err)
	}
	cfg.AdmissionStore = burrow.NewFileStore(filepath.Join(dir, "attempts.json"))

	r := burrow.NewRedialer(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tn, err := r.Next(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer tn.Close()

	client := &http.Client{Transport: &http.Transport{DialContext: tn.DialContext}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://10.88.0.1:8080/hello.txt", nil)
	if err != nil {
		log.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("%s", body)
}

// A configuration whose key paths name another machine's files, read from
// where the files really are, by base name.
func ExampleParseConfig() {
	data, err := os.ReadFile("device/client.ovpn") // says "ca /some/device/path/keys/ca.crt", ...
	if err != nil {
		log.Fatal(err)
	}
	keys := os.DirFS("device/keys")
	cfg, _, err := burrow.ParseConfig(data, func(p string) ([]byte, error) {
		// The base name, cut at either separator: the paths may be Windows ones.
		return fs.ReadFile(keys, p[strings.LastIndexAny(p, `/\`)+1:])
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(cfg.Remotes), "remotes")
}

// A UDP service that keeps its socket across reconnects and re-announces
// its address when a new tunnel brings a different one.
func ExampleSupervise() {
	cfg, _, err := burrow.LoadConfig("client.ovpn")
	if err != nil {
		log.Fatal(err)
	}
	s, err := burrow.Supervise(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	pc, err := s.ListenUDP(5000)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			select {
			case e := <-s.Events():
				if e.Kind == burrow.EventAddressChanged {
					log.Printf("now at %v (was %v): announce it", e.Local, e.PrevLocal)
				}
			case <-s.Done():
				return
			}
		}
	}()
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			// The supervisor ended (s.Err() says why), or the socket's own
			// error on a live tunnel, such as a port another socket holds.
			log.Fatal(err)
		}
		_, _ = pc.WriteTo(buf[:n], from)
	}
}
