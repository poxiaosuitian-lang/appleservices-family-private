package control

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlRequiresLocalHostSecretAndNoBrowserOrigin(t *testing.T) {
	server, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for _, test := range []struct{ name, token, host, origin string }{
		{"missing-token", "", "", ""}, {"wrong-token", "wrong", "", ""},
		{"foreign-host", server.Record.Token, "attacker.example", ""},
		{"browser-origin", server.Record.Token, "", "http://attacker.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, _ := http.NewRequest("POST", server.Record.URL+"/action", bytes.NewBufferString(`{"action":"code"}`))
			request.Header.Set("X-Control-Token", test.token)
			if test.host != "" {
				request.Host = test.host
			}
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != 403 {
				t.Fatal("unauthorized control request reached daemon")
			}
		})
	}
}

func TestControlDeliversCodeOnlyToRequestAndRemovesCapability(t *testing.T) {
	dir := t.TempDir()
	server, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]any{"pid": server.Record.PID, "running": true})
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	received := make(chan string, 1)
	go func() {
		command := <-server.Commands
		received <- command.Action.Action
		command.Reply <- Result{OK: true, Code: "000123", HideAt: time.Now().Add(time.Minute)}
	}()
	request, _ := http.NewRequest("POST", server.Record.URL+"/action", bytes.NewBufferString(`{"action":"code"}`))
	request.Header.Set("X-Control-Token", server.Record.Token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var result Result
	err = json.NewDecoder(response.Body).Decode(&result)
	response.Body.Close()
	if err != nil || !result.OK || result.Code != "000123" || <-received != "code" {
		t.Fatal("code response was lost")
	}
	files, _ := os.ReadDir(dir)
	for _, file := range files {
		data, _ := os.ReadFile(filepath.Join(dir, file.Name()))
		if bytes.Contains(data, []byte("000123")) {
			t.Fatal("verification code persisted to disk")
		}
	}
	server.Close()
	if _, err := os.Stat(filepath.Join(dir, "control.json")); !os.IsNotExist(err) {
		t.Fatal("control capability survived shutdown")
	}
}

func TestControlDeliversLastReplyWhenWorkerStops(t *testing.T) {
	server, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case command := <-server.Commands:
			command.Reply <- Result{Stage: "account-inactive"}
		case <-time.After(3 * time.Second):
		}
		server.Close()
	}()
	request, _ := http.NewRequest("POST", server.Record.URL+"/action", bytes.NewBufferString(`{"action":"refresh"}`))
	request.Header.Set("X-Control-Token", server.Record.Token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result Result
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil || result.Stage != "account-inactive" {
		t.Fatal("last reply was lost during shutdown")
	}
	<-done
}

func TestControlRejectsUnknownOrOversizedInput(t *testing.T) {
	server, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for _, body := range []string{`{"action":"delete-account"}`, `{"action":"code","unexpected":"value"}`, `{"action":"code"} {"action":"allow"}`} {
		request, _ := http.NewRequest("POST", server.Record.URL+"/action", bytes.NewBufferString(body))
		request.Header.Set("X-Control-Token", server.Record.Token)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != 400 {
			t.Fatal("ambiguous control input accepted")
		}
	}
}

func TestControlAcceptsHMEWebTermsAction(t *testing.T) {
	dir := t.TempDir()
	server, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	data, _ := json.Marshal(map[string]any{"pid": server.Record.PID, "running": true})
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	go func() {
		command := <-server.Commands
		command.Reply <- Result{OK: command.Action.Action == "hme-accept-terms"}
	}()
	request, _ := http.NewRequest("POST", server.Record.URL+"/action", bytes.NewBufferString(`{"action":"hme-accept-terms"}`))
	request.Header.Set("X-Control-Token", server.Record.Token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result Result
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&result) != nil || !result.OK {
		t.Fatal("hme-accept-terms action was not delivered")
	}
}

func TestControlDispatchesWebRecoveryWithLongTimeout(t *testing.T) {
	server, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	received := make(chan bool, 1)
	go func() {
		select {
		case command := <-server.Commands:
			deadline, ok := command.Context.Deadline()
			received <- command.Action.Action == "hme-server-web-recover" && ok && time.Until(deadline) > 170*time.Second
			command.Reply <- Result{OK: true}
		case <-time.After(3 * time.Second):
			received <- false
		}
	}()
	req, _ := http.NewRequest("POST", server.Record.URL+"/action", bytes.NewBufferString(`{"action":"hme-server-web-recover"}`))
	req.Header.Set("X-Control-Token", server.Record.Token)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || !<-received {
		t.Fatal("web recovery was rejected or timeout too short")
	}
}
