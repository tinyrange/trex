// Command httpproxy serves a fixed HTTP origin through a loopback listener.
package main

import (
	"errors"
	"flag"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/tinyrange/trex/web/httpproxy"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "numeric loopback listen address")
	upstream := flag.String("upstream", "", "fixed upstream HTTP(S) origin")
	host := flag.String("host", "", "override the upstream Host header")
	flag.Parse()
	if *upstream == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*listen, *upstream, *host); err != nil {
		log.Fatal(err)
	}
}

func run(listen, upstream, host string) error {
	address, err := netip.ParseAddrPort(listen)
	if err != nil || !address.Addr().IsLoopback() || address.Port() == 0 {
		return errors.New("listen must be a numeric loopback address with a nonzero port")
	}
	origin, err := url.Parse(upstream)
	if err != nil {
		return err
	}
	handler, err := httpproxy.New(origin, httpproxy.Options{Host: host})
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              address.String(),
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	log.Printf("HTTP gateway listening on %s", address)
	return server.ListenAndServe()
}
