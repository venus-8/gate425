// Kubernetes HTTP for gate425. TLS is Go's crypto/tls, the stack kubectl uses.
// A sandboxed URLSession never presents this cluster's client certificate.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const maxBody = 8 << 20

type request struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Body   string `json:"body"`
	CA     string `json:"ca"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Bearer string `json:"bearer"`
}

type response struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error=%s\n", err.Error())
		os.Exit(1)
	}
}

func run() error {
	var req request
	dec := json.NewDecoder(io.LimitReader(os.Stdin, maxBody))
	if err := dec.Decode(&req); err != nil {
		return errors.New("request")
	}
	if req.Method == "" || req.URL == "" || req.CA == "" {
		return errors.New("request")
	}
	status, body, err := call(req)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(response{Status: status, Body: string(body)})
}

func call(req request) (int, []byte, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(req.CA)) {
		return 0, nil, errors.New("ca")
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	if req.Cert != "" || req.Key != "" {
		pair, err := tls.X509KeyPair([]byte(req.Cert), []byte(req.Key))
		if err != nil {
			return 0, nil, errors.New("identity")
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequest(req.Method, req.URL, body)
	if err != nil {
		return 0, nil, errors.New("url")
	}
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "gate425")
	if req.Body != "" {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	if req.Bearer != "" {
		httpReq.Header.Set("Authorization", "Bearer "+req.Bearer)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return 0, nil, errors.New("tls")
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return 0, nil, errors.New("read")
	}
	return resp.StatusCode, payload, nil
}
