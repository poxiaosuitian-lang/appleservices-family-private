package icloud

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAddrToolCatalogGeneratesDistinctValidUSAddresses(t *testing.T) {
	seenStreets := map[string]bool{}
	seenPhones := map[string]bool{}
	for i := 0; i < 40; i++ {
		addr, err := GenerateAddrToolUSBillingAddress("")
		if err != nil {
			t.Fatalf("GenerateAddrToolUSBillingAddress failed at %d: %v", i, err)
		}
		if _, _, err := validateUSBillingAddress(addr); err != nil {
			t.Fatalf("generated invalid US billing address %+v: %v", addr, err)
		}
		if addr.FirstName == "" || addr.LastName == "" {
			t.Fatalf("expected personal name from addrtool catalog: %+v", addr)
		}
		seenStreets[addr.Street1] = true
		seenPhones[addr.PhoneAreaCode+"-"+addr.PhoneNumber] = true
	}
	if len(seenStreets) < 30 || len(seenPhones) < 35 {
		t.Fatalf("addresses were not sufficiently distinct: streets=%d phones=%d", len(seenStreets), len(seenPhones))
	}

	orAddr, err := GenerateAddrToolUSBillingAddress("Oregon")
	if err != nil || orAddr.State != "OR" {
		t.Fatalf("state filter failed: addr=%+v err=%v", orAddr, err)
	}
}

func TestFetchAddrToolCatalogFromMockNextJSPage(t *testing.T) {
	const mockChunkJS = `"use strict";(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[4866],{5462:(e,a,o)=>{let n={male:{first:["Liam","Noah"]},female:{first:["Emma","Olivia"]},surnames:["Smith","Johnson"]},i={OR:{name:"Oregon",code:"OR",capital:"Salem",cities:[{name:"Portland",population:652503,zipcodes:["97201","97204"],coordinates:[45.5152,-122.6784],areaCode:"503"}]},DE:{name:"Delaware",code:"DE",capital:"Dover",cities:[{name:"Wilmington",population:70898,zipcodes:["19801"],coordinates:[39.7391,-75.5398],areaCode:"302"}]}},d=["Main St","Oak Ave","Cedar St"];},9336:(e,a,o)=>{class m{generateAddressInfo(e,a){return{}}}}}]);`

	mux := http.NewServeMux()
	mux.HandleFunc("/zh-cn/us-address", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><script src="/_next/static/chunks/webpack-123.js"></script><script src="/_next/static/chunks/4866-mock.js"></script></head><body></body></html>`))
	})
	mux.HandleFunc("/_next/static/chunks/4866-mock.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(mockChunkJS))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	catalog, err := fetchAddrToolCatalogFromURL(context.Background(), srv.URL+"/zh-cn/us-address", srv.Client())
	if err != nil {
		t.Fatalf("fetchAddrToolCatalogFromURL failed: %v", err)
	}
	if len(catalog.States) != 2 || len(catalog.Streets) != 3 || len(catalog.FirstNames) != 4 || len(catalog.LastNames) != 2 {
		t.Fatalf("unexpected parsed catalog counts: %+v", catalog)
	}
	addr, err := sampleAddrToolCatalog(catalog, "")
	if err != nil || (addr.State != "OR" && addr.State != "DE") {
		t.Fatalf("unexpected sampled address: %+v err=%v", addr, err)
	}
}
