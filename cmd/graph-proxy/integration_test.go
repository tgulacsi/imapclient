// Copyright 2026 Tamás Gulácsi. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main_test

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/UNO-SOFT/zlog/v2"
	imap "github.com/emersion/go-imap/v2"
	imapclient "github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"
	smtpc "github.com/emersion/go-smtp"
	"github.com/tgulacsi/imapclient/cmd/graph-proxy/imap-proxy"
	pconfig "github.com/tgulacsi/imapclient/cmd/graph-proxy/lib"
	"github.com/tgulacsi/imapclient/cmd/graph-proxy/smtp-proxy"
)

const (
	testTenantID   = "11111111-1111-1111-1111-111111111111"
	testClientID   = "22222222-2222-2222-2222-222222222222"
	testClientAuth = "secret-from-test"
	testUserID     = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	testUPN        = "alice@example.test"
	inboxID        = "inbox"
	sentID         = "sentitems"
)

var testMIME = []byte("From: Alice <alice@example.test>\r\n" +
	"To: Bob <bob@example.test>\r\n" +
	"Subject: Integration test message\r\n" +
	"Message-ID: <integration-1@example.test>\r\n" +
	"Date: Wed, 01 Jan 2025 12:00:00 +0000\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"Hello from the graph-proxy integration test.\r\n")

type fakeHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type fakeFolder struct {
	ID              string `json:"id"`
	DisplayName     string `json:"displayName"`
	ParentFolderID  string `json:"parentFolderId,omitempty"`
	TotalItemCount  int    `json:"totalItemCount"`
	UnreadItemCount int    `json:"unreadItemCount"`
}

type fakeMessage struct {
	ID                     string       `json:"id"`
	ParentFolderID         string       `json:"parentFolderId,omitempty"`
	IsRead                 bool         `json:"isRead"`
	Flag                   *fakeFlag    `json:"flag,omitempty"`
	Subject                string       `json:"subject,omitempty"`
	InternetMessageHeaders []fakeHeader `json:"internetMessageHeaders,omitempty"`
	Body                   *fakeBody    `json:"body,omitempty"`
	ToRecipients           []any        `json:"toRecipients,omitempty"`
	raw                    []byte
}

type fakeFlag struct {
	FlagStatus string `json:"flagStatus"`
}

type fakeBody struct {
	ContentType string `json:"contentType"`
	Content     string `json:"content"`
}

type fakeGraph struct {
	t           *testing.T
	mu          sync.Mutex
	srv         *httptest.Server
	folders     map[string]*fakeFolder
	order       []string
	messages    map[string]*fakeMessage
	sent       []map[string]any
	requests   []string
	tokenCalls int
}

func newFakeGraph(t *testing.T) *fakeGraph {
	t.Helper()
	g := &fakeGraph{
		t:        t,
		folders:  make(map[string]*fakeFolder),
		messages: make(map[string]*fakeMessage),
	}
	g.addFolder(inboxID, "INBOX", "")
	g.addFolder(sentID, "Sent Items", "")
	g.addFolder("drafts", "Drafts", "")
	g.addFolder("deleteditems", "Deleted Items", "")
	g.addFolder("junkemail", "Junk Email", "")
	g.addFolder("archive", "Archive", "")
	g.addMessage("msg-1", inboxID, false, testMIME)
	g.addMessage("msg-2", inboxID, true, []byte("From: bob@example.test\r\n"+
		"To: alice@example.test\r\nSubject: Second message\r\n"+
		"Message-ID: <integration-2@example.test>\r\n"+
		"Date: Thu, 02 Jan 2025 12:00:00 +0000\r\n"+
		"Content-Type: text/plain\r\n\r\nSecond body.\r\n"))
	g.srv = httptest.NewTLSServer(http.HandlerFunc(g.serveHTTP))
	t.Cleanup(g.srv.Close)
	trustTestServerCert(t, g.srv)
	return g
}

func (g *fakeGraph) addFolder(id, displayName, parentID string) *fakeFolder {
	f := &fakeFolder{ID: id, DisplayName: displayName, ParentFolderID: parentID}
	g.folders[id] = f
	g.order = append(g.order, id)
	return f
}

func (g *fakeGraph) addMessage(id, folderID string, isRead bool, raw []byte) *fakeMessage {
	m, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		g.t.Fatalf("parse MIME fixture: %v", err)
	}
	body, _ := io.ReadAll(m.Body)
	var hdrs []fakeHeader
	for k, vv := range m.Header {
		if strings.HasPrefix(strings.ToLower(k), "content-") {
			continue
		}
		for _, v := range vv {
			hdrs = append(hdrs, fakeHeader{Name: k, Value: v})
		}
	}
	slices.SortFunc(hdrs, func(a, b fakeHeader) int { return strings.Compare(a.Name, b.Name) })
	gm := &fakeMessage{
		ID:             id,
		ParentFolderID: folderID,
		IsRead:         isRead,
		Subject:        m.Header.Get("Subject"),
		Body:           &fakeBody{ContentType: "text", Content: string(body)},
		InternetMessageHeaders: hdrs,
		raw:                    raw,
	}
	g.messages[id] = gm
	g.recount()
	return gm
}

func (g *fakeGraph) recount() {
	for _, f := range g.folders {
		f.TotalItemCount, f.UnreadItemCount = 0, 0
	}
	for _, m := range g.messages {
		if f := g.folders[m.ParentFolderID]; f != nil {
			f.TotalItemCount++
			if !m.IsRead {
				f.UnreadItemCount++
			}
		}
	}
}

func (g *fakeGraph) userJSON() map[string]any {
	return map[string]any{
		"id":                  testUserID,
		"displayName":         "Alice",
		"mail":                testUPN,
		"userPrincipalName":   testUPN,
		"@odata.type":         "#microsoft.graph.user",
	}
}

func (g *fakeGraph) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		g.t.Errorf("encode response: %v", err)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (g *fakeGraph) serveHTTP(w0 http.ResponseWriter, r *http.Request) {
	w := &statusRecorder{ResponseWriter: w0, status: http.StatusOK}
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() { g.t.Logf("fake graph: %s %s -> %d", r.Method, r.URL.RequestURI(), w.status) }()
	g.requests = append(g.requests, r.Method+" "+r.URL.RequestURI())

	if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
		base := "https://" + r.Host
		g.writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                base + "/" + testTenantID + "/v2.0",
			"authorization_endpoint":                base + "/" + testTenantID + "/oauth2/v2.0/authorize",
			"token_endpoint":                        base + "/" + testTenantID + "/oauth2/v2.0/token",
			"response_types_supported":              []string{"code", "id_token"},
			"subject_types_supported":               []string{"pairwise"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
		g.tokenCalls++
		if err := r.ParseForm(); err != nil {
			g.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		if r.Form.Get("client_secret") != testClientAuth {
			g.writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
			return
		}
		g.writeJSON(w, http.StatusOK, map[string]any{
			"token_type":   "Bearer",
			"expires_in":   3600,
			"access_token": "fake-access-token",
			"scope":        r.Form.Get("scope"),
		})
		return
	}

	segs := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(segs) < 1 || segs[0] != "users" {
		g.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "NotFound", "message": "unknown path"}})
		return
	}
	if len(segs) == 1 {
		if r.Method == http.MethodGet {
			g.writeJSON(w, http.StatusOK, map[string]any{"value": []any{g.userJSON()}})
		} else {
			g.writeJSON(w, http.StatusMethodNotAllowed, nil)
		}
		return
	}
	user := segs[1]
	if user != testUserID && user != testUPN && user != "me-token-to-replace" {
		g.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "Request_ResourceNotFound", "message": "user not found"}})
		return
	}
	rest := segs[2:]
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			g.writeJSON(w, http.StatusOK, g.userJSON())
		default:
			g.writeJSON(w, http.StatusMethodNotAllowed, nil)
		}
		return
	}
	if rest[0] == "sendMail" && r.Method == http.MethodPost {
		var body map[string]any
		if err := readJSONBody(r, &body); err != nil {
			g.t.Logf("sendMail decode error: %v", err)
			g.writeJSON(w, http.StatusBadRequest, nil)
			return
		}
		g.sent = append(g.sent, body)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if rest[0] != "mailFolders" && rest[0] != "messages" {
		g.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "NotFound"}})
		return
	}
	if rest[0] == "mailFolders" {
		g.serveFolders(w, r, rest[1:])
		return
	}
	g.serveMessages(w, r, rest[1:])
}

func readJSONBody(r *http.Request, v any) error {
	var rd io.Reader = r.Body
	if strings.Contains(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(rd)
		if err != nil {
			return err
		}
		defer gz.Close()
		rd = gz
	}
	return json.NewDecoder(rd).Decode(v)
}

func (g *fakeGraph) folderList(filter string) []*fakeFolder {
	var out []*fakeFolder
	for _, id := range g.order {
		f := g.folders[id]
		if f == nil {
			continue
		}
		if filter != "" && !strings.EqualFold(f.DisplayName, filter) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (g *fakeGraph) serveFolders(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			filter := ""
			if s := r.URL.Query().Get("$filter"); strings.HasPrefix(s, "displayName:") {
				filter = strings.Trim(s[len("displayName:"):], "'")
			}
			g.writeJSON(w, http.StatusOK, map[string]any{"value": g.folderList(filter)})
		case http.MethodPost:
			var body fakeFolder
			if err := readJSONBody(r, &body); err != nil {
				g.writeJSON(w, http.StatusBadRequest, nil)
				return
			}
			id := fmt.Sprintf("folder-%d", len(g.folders)+1)
			f := g.addFolder(id, body.DisplayName, body.ParentFolderID)
			g.writeJSON(w, http.StatusCreated, f)
		default:
			g.writeJSON(w, http.StatusMethodNotAllowed, nil)
		}
		return
	}
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			if f := g.folders[rest[0]]; f != nil {
				g.writeJSON(w, http.StatusOK, f)
			} else {
				g.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "ErrorItemNotFound"}})
			}
		case http.MethodDelete:
			delete(g.folders, rest[0])
			w.WriteHeader(http.StatusNoContent)
		default:
			g.writeJSON(w, http.StatusMethodNotAllowed, nil)
		}
		return
	}
	switch rest[1] {
	case "childFolders":
		if len(rest) == 2 {
			switch r.Method {
			case http.MethodGet:
				var out []*fakeFolder
				for _, f := range g.folderList("") {
					if f.ParentFolderID == rest[0] {
						out = append(out, f)
					}
				}
				g.writeJSON(w, http.StatusOK, map[string]any{"value": out})
			case http.MethodPost:
				var body fakeFolder
				if err := readJSONBody(r, &body); err != nil {
					g.writeJSON(w, http.StatusBadRequest, nil)
					return
				}
				id := fmt.Sprintf("folder-%d", len(g.folders)+1)
				f := g.addFolder(id, body.DisplayName, rest[0])
				g.writeJSON(w, http.StatusCreated, f)
			default:
				g.writeJSON(w, http.StatusMethodNotAllowed, nil)
			}
			return
		}
		if r.Method == http.MethodDelete && len(rest) == 3 {
			delete(g.folders, rest[2])
			w.WriteHeader(http.StatusNoContent)
			return
		}
	case "messages":
		if len(rest) == 2 && r.Method == http.MethodGet {
			var out []*fakeMessage
			for _, m := range g.messages {
				if m.ParentFolderID == rest[0] {
					out = append(out, m)
				}
			}
			slices.SortFunc(out, func(a, b *fakeMessage) int { return strings.Compare(a.ID, b.ID) })
			g.writeJSON(w, http.StatusOK, map[string]any{"value": out})
			return
		}
		if len(rest) == 3 {
			if id, ok := g.messages[rest[2]]; ok && id.ParentFolderID == rest[0] {
				if r.Method == http.MethodDelete {
					delete(g.messages, rest[2])
					g.recount()
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
	}
	g.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "NotFound"}})
}

func (g *fakeGraph) serveMessages(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 0 && r.Method == http.MethodPost {
		var body fakeMessage
		if err := readJSONBody(r, &body); err != nil {
			g.writeJSON(w, http.StatusBadRequest, nil)
			return
		}
		id := fmt.Sprintf("created-%d", len(g.messages)+1)
		raw := []byte("From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\n" +
			"Subject: " + body.Subject + "\r\nContent-Type: text/plain\r\n\r\n" +
			func() string {
				if body.Body != nil {
					return body.Body.Content
				}
				return ""
			}() + "\r\n")
		m := g.addMessage(id, body.ParentFolderID, false, raw)
		g.writeJSON(w, http.StatusCreated, m)
		return
	}
	if len(rest) < 1 {
		g.writeJSON(w, http.StatusNotFound, nil)
		return
	}
	m, ok := g.messages[rest[0]]
	if !ok {
		g.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "ErrorItemNotFound", "message": "not found"}})
		return
	}
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			g.writeJSON(w, http.StatusOK, m)
		case http.MethodPatch:
			var upd struct {
				IsRead *bool     `json:"isRead"`
				Flag   *fakeFlag `json:"flag"`
			}
			if err := readJSONBody(r, &upd); err != nil {
				g.writeJSON(w, http.StatusBadRequest, nil)
				return
			}
			if upd.IsRead != nil {
				m.IsRead = *upd.IsRead
			}
			if upd.Flag != nil {
				m.Flag = upd.Flag
			}
			g.recount()
			g.writeJSON(w, http.StatusOK, m)
		case http.MethodDelete:
			delete(g.messages, rest[0])
			g.recount()
			w.WriteHeader(http.StatusNoContent)
		default:
			g.writeJSON(w, http.StatusMethodNotAllowed, nil)
		}
		return
	}
	switch rest[1] {
	case "$value":
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "message/rfc822")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(m.raw)
			return
		}
	case "copy", "move":
		if r.Method == http.MethodPost {
			var body struct {
				DestinationID string `json:"destinationId"`
			}
			if err := readJSONBody(r, &body); err != nil {
				g.writeJSON(w, http.StatusBadRequest, nil)
				return
			}
			if rest[1] == "move" {
				delete(g.messages, rest[0])
			}
			id := fmt.Sprintf("copied-%d", len(g.messages)+1)
			nm := *m
			nm.ID = id
			nm.ParentFolderID = body.DestinationID
			g.addMessage(id, body.DestinationID, nm.IsRead, nm.raw)
			nm.Flag = m.Flag
			g.messages[id].Flag = m.Flag
			g.writeJSON(w, http.StatusCreated, nm)
			return
		}
	}
	g.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "NotFound"}})
}

func (g *fakeGraph) requestLog() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.requests)
}

func (g *fakeGraph) sentMail() []map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]any(nil), g.sent...)
}

type runningProxy struct {
	imapAddr, smtpAddr string
	fake               *fakeGraph
	cancel             context.CancelFunc
}

func startProxy(t *testing.T) *runningProxy {
	t.Helper()
	fake := newFakeGraph(t)
	t.Setenv("AZURE_AUTHORITY_HOST", fake.srv.URL)
	cacheDir := t.TempDir()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conf := pconfig.ProxyConfig{
		ClientID:     testClientID,
		GraphBaseURL: fake.srv.URL,
		RateLimit:    1000,
	}
	ctx = withTestLogger(ctx, t)

	ip, err := imap_proxy.New(ctx, conf, cacheDir, 1)
	if err != nil {
		cancel()
		t.Fatalf("imap_proxy.New: %v", err)
	}
	t.Cleanup(func() { _ = ip.Close() })
	sp, err := smtp_proxy.New(ctx, conf)
	if err != nil {
		cancel()
		t.Fatalf("smtp_proxy.New: %v", err)
	}

	imapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatalf("listen IMAP: %v", err)
	}
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		imapLn.Close()
		cancel()
		t.Fatalf("listen SMTP: %v", err)
	}
	go func() { _ = ip.Serve(imapLn) }()
	go func() { _ = sp.Serve(smtpLn) }()
	t.Cleanup(func() { _ = sp.Close() })

	return &runningProxy{
		imapAddr: imapLn.Addr().String(),
		smtpAddr: smtpLn.Addr().String(),
		fake:     fake,
		cancel:   cancel,
	}
}

// trustTestServerCert lets the Azure SDK's own HTTP client reach the TLS test
// server without changing production credential code.
func trustTestServerCert(t *testing.T, srv *httptest.Server) {
	t.Helper()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	certFile := filepath.Join(t.TempDir(), "test-ca.pem")
	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatalf("write test cert: %v", err)
	}
	t.Setenv("SSL_CERT_FILE", certFile)
}

func withTestLogger(ctx context.Context, t *testing.T) context.Context {
	t.Helper()
	if os.Getenv("GRAPH_PROXY_TEST_LOG") != "" {
		return zlog.NewSContext(ctx, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}
	return zlog.NewSContext(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func (p *runningProxy) dialIMAP(t *testing.T) *imapclient.Client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", p.imapAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial IMAP: %v", err)
	}
	c := imapclient.New(conn, nil)
	if err := c.WaitGreeting(); err != nil {
		t.Fatalf("IMAP greeting: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (p *runningProxy) login(t *testing.T, c *imapclient.Client) {
	t.Helper()
	if err := c.Login(testUPN+"\n"+testTenantID, testClientAuth).Wait(); err != nil {
		t.Fatalf("IMAP LOGIN: %v", err)
	}
}

func TestIMAPCapabilityAndLogin(t *testing.T) {
	p := startProxy(t)
	c := p.dialIMAP(t)

	caps, err := c.Capability().Wait()
	if err != nil {
		t.Fatalf("CAPABILITY (pre-auth): %v", err)
	}
	if !caps.Has(imap.CapIMAP4rev1) {
		t.Errorf("pre-auth CAPABILITY missing IMAP4rev1 (have %v)", caps)
	}
	if err := c.Login(testUPN+"\n"+testTenantID, "wrong-secret").Wait(); err == nil {
		t.Fatal("LOGIN with wrong client secret unexpectedly succeeded")
	}
	if err := c.Login(testUPN, testClientAuth).Wait(); err == nil {
		t.Fatal("LOGIN without tenant separator unexpectedly succeeded")
	}
	p.login(t, c)

	caps, err = c.Capability().Wait()
	if err != nil {
		t.Fatalf("CAPABILITY (post-auth): %v", err)
	}
	for _, want := range []imap.Cap{imap.CapIMAP4rev1, imap.CapNamespace, imap.CapUIDPlus, imap.CapESearch, imap.CapStatusSize} {
		if !caps.Has(want) {
			t.Errorf("post-auth CAPABILITY missing %v (have %v)", want, caps)
		}
	}

	ns, err := c.Namespace().Wait()
	if err != nil {
		t.Fatalf("NAMESPACE: %v", err)
	}
	if len(ns.Personal) != 1 || ns.Personal[0].Delim != '/' {
		t.Errorf("NAMESPACE = %+v, want one personal namespace with '/' delimiter", ns)
	}
	if err := c.Logout().Wait(); err != nil {
		t.Fatalf("LOGOUT: %v", err)
	}
}

func TestIMAPListSelectFetch(t *testing.T) {
	p := startProxy(t)
	c := p.dialIMAP(t)
	p.login(t, c)

	ldata, err := c.List("", "*", nil).Collect()
	if err != nil {
		t.Fatalf("LIST: %v", err)
	}
	var names []string
	for _, d := range ldata {
		names = append(names, d.Mailbox)
		if d.Delim != '/' {
			t.Errorf("LIST %q delimiter = %q, want '/'", d.Mailbox, d.Delim)
		}
	}
	slices.Sort(names)
	if !slices.Contains(names, "INBOX") || !slices.Contains(names, "Sent Items") {
		t.Fatalf("LIST names = %v, want INBOX and Sent Items", names)
	}

	st, err := c.Status("INBOX", &imap.StatusOptions{NumMessages: true, NumUnseen: true}).Wait()
	if err != nil {
		t.Fatalf("STATUS: %v", err)
	}
	if *st.NumMessages != 2 || *st.NumUnseen != 1 {
		t.Errorf("STATUS INBOX = %+v, want 2 messages, 1 unseen", st)
	}

	sel, err := c.Select("INBOX", nil).Wait()
	if err != nil {
		t.Fatalf("SELECT: %v", err)
	}
	if sel.NumMessages != 2 {
		t.Errorf("SELECT NumMessages = %d, want 2", sel.NumMessages)
	}
	if sel.UIDValidity == 0 || sel.UIDNext == 0 {
		t.Errorf("SELECT UIDValidity/UIDNext = %d/%d, want non-zero", sel.UIDValidity, sel.UIDNext)
	}

	got, err := c.Fetch(imap.SeqSetNum(1, 2), &imap.FetchOptions{
		UID:         true,
		Flags:       true,
		BodySection: []*imap.FetchItemBodySection{{}},
	}).Collect()
	if err != nil {
		t.Fatalf("FETCH: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("FETCH returned %d messages, want 2", len(got))
	}
	bySubject := make(map[string]*imapclient.FetchMessageBuffer, len(got))
	for _, d := range got {
		if d.UID == 0 || len(d.BodySection) == 0 {
			t.Fatalf("FETCH message missing UID or BODY[]: %+v", d)
		}
		parsed, err := mail.ReadMessage(strings.NewReader(string(d.BodySection[0].Bytes)))
		if err != nil {
			t.Fatalf("parse FETCH BODY[]: %v", err)
		}
		bySubject[parsed.Header.Get("Subject")] = d
	}
	m1 := bySubject["Integration test message"]
	m2 := bySubject["Second message"]
	if m1 == nil || m2 == nil {
		t.Fatalf("FETCH missing expected messages: %v", bySubject)
	}
	if slices.Contains(m1.Flags, imap.FlagSeen) {
		t.Errorf("FETCH flags of msg-1 = %v, want \\Seen to be absent", m1.Flags)
	}
	if !slices.Contains(m2.Flags, imap.FlagSeen) {
		t.Errorf("FETCH flags of msg-2 = %v, want \\Seen", m2.Flags)
	}
	if err := c.Logout().Wait(); err != nil {
		t.Fatalf("LOGOUT: %v", err)
	}
}

func TestSMTPSendMail(t *testing.T) {
	p := startProxy(t)
	conn, err := net.DialTimeout("tcp", p.smtpAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial SMTP: %v", err)
	}
	c := smtpc.NewClient(conn)
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Auth(sasl.NewPlainClient("", testUPN+"\n"+testTenantID, testClientAuth)); err != nil {
		t.Fatalf("SMTP AUTH: %v", err)
	}
	if err := c.SendMail("alice@example.test", []string{"bob@example.test"}, strings.NewReader(string(testMIME))); err != nil {
		t.Fatalf("SMTP SendMail: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("SMTP QUIT: %v", err)
	}
	sent := p.fake.requestLog()
	found := false
	for _, r := range sent {
		if strings.Contains(r, "/sendMail") {
			found = true
		}
	}
	if !found {
		t.Errorf("Graph sendMail was not called; requests: %v", sent)
	}
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	if len(p.fake.sent) != 1 {
		t.Fatalf("Graph sendMail payloads = %d, want 1", len(p.fake.sent))
	}
	if !strings.Contains(fmt.Sprint(p.fake.sent[0]), "Integration test message") {
		t.Errorf("sendMail payload = %#v, want subject from RFC 5322 header", p.fake.sent[0])
	}
}

func TestSMTPAuthFailure(t *testing.T) {
	p := startProxy(t)
	conn, err := net.DialTimeout("tcp", p.smtpAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial SMTP: %v", err)
	}
	c := smtpc.NewClient(conn)
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Auth(sasl.NewPlainClient("", testUPN+"\n"+testTenantID, "wrong-secret")); err == nil {
		t.Fatal("SMTP AUTH with wrong client secret unexpectedly succeeded")
	}
}

func inboxUIDs(t *testing.T, c *imapclient.Client) []imap.UID {
	t.Helper()
	data, err := c.Fetch(imap.SeqSetNum(1, 2), &imap.FetchOptions{UID: true}).Collect()
	if err != nil {
		t.Fatalf("FETCH UID: %v", err)
	}
	uids := make([]imap.UID, 0, len(data))
	for _, d := range data {
		uids = append(uids, d.UID)
	}
	slices.Sort(uids)
	return uids
}

func TestIMAPStoreAndUIDExpunge(t *testing.T) {
	p := startProxy(t)
	c := p.dialIMAP(t)
	p.login(t, c)
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("SELECT: %v", err)
	}
	uids := inboxUIDs(t, c)
	if len(uids) != 2 {
		t.Fatalf("inboxUIDs = %v, want 2 UIDs", uids)
	}
	stored, err := c.Store(imap.UIDSetNum(uids[0]), &imap.StoreFlags{
		Op:    imap.StoreFlagsAdd,
		Flags: []imap.Flag{imap.FlagSeen},
	}, nil).Collect()
	if err != nil {
		t.Fatalf("UID STORE +FLAGS (\\Seen): %v", err)
	}
	if len(stored) != 1 || !slices.Contains(stored[0].Flags, imap.FlagSeen) {
		t.Fatalf("UID STORE returned %+v, want updated \\Seen flag", stored)
	}
	p.fake.mu.Lock()
	if !p.fake.messages["msg-1"].IsRead {
		t.Errorf("Graph message msg-1 was not marked isRead")
	}
	p.fake.mu.Unlock()

	if _, err := c.UIDExpunge(imap.UIDSetNum(uids[0])).Collect(); err != nil {
		t.Fatalf("UID EXPUNGE: %v", err)
	}
	p.fake.mu.Lock()
	_, exists := p.fake.messages["msg-1"]
	p.fake.mu.Unlock()
	if exists {
		t.Error("Graph message msg-1 was not deleted by UID EXPUNGE")
	}
}

func TestIMAPCopyAndMove(t *testing.T) {
	p := startProxy(t)
	c := p.dialIMAP(t)
	p.login(t, c)
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("SELECT: %v", err)
	}
	uids := inboxUIDs(t, c)
	if len(uids) != 2 {
		t.Fatalf("inboxUIDs = %v, want 2 UIDs", uids)
	}
	copied, err := c.Copy(imap.UIDSetNum(uids[0]), "Sent Items").Wait()
	if err != nil {
		t.Fatalf("UID COPY: %v", err)
	}
	if src, ok := copied.SourceUIDs.Nums(); !ok || len(src) != 1 {
		t.Errorf("COPY source UIDs = %v, want one", copied.SourceUIDs)
	}
	if dst, ok := copied.DestUIDs.Nums(); !ok || len(dst) != 1 {
		t.Errorf("COPY destination UIDs = %v, want one", copied.DestUIDs)
	}
	moved, err := c.Move(imap.UIDSetNum(uids[1]), "Sent Items").Wait()
	if err != nil {
		t.Fatalf("UID MOVE: %v", err)
	}
	srcSet, _ := moved.SourceUIDs.(imap.UIDSet)
	dstSet, _ := moved.DestUIDs.(imap.UIDSet)
	if src, ok := srcSet.Nums(); !ok || len(src) != 1 {
		t.Errorf("MOVE source UIDs = %v, want one", moved.SourceUIDs)
	}
	if dst, ok := dstSet.Nums(); !ok || len(dst) != 1 {
		t.Errorf("MOVE destination UIDs = %v, want one", moved.DestUIDs)
	}
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	if p.fake.messages["msg-2"] != nil {
		t.Error("Graph message msg-2 still in INBOX after MOVE")
	}
	sentCount := 0
	for _, m := range p.fake.messages {
		if m.ParentFolderID == sentID {
			sentCount++
		}
	}
	if sentCount != 2 {
		t.Errorf("Sent Items has %d messages, want 2 (copied + moved)", sentCount)
	}
}

func TestIMAPSearchAndEnvelope(t *testing.T) {
	p := startProxy(t)
	c := p.dialIMAP(t)
	p.login(t, c)
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("SELECT: %v", err)
	}
	uids := inboxUIDs(t, c)
	res, err := c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		t.Fatalf("UID SEARCH: %v", err)
	}
	gotUIDs, ok := res.All.(imap.UIDSet)
	if !ok {
		t.Fatalf("UID SEARCH returned non-UID set %T", res.All)
	}
	found, _ := gotUIDs.Nums()
	if len(found) != len(uids) {
		t.Errorf("UID SEARCH returned %v, want %v", found, uids)
	}

	data, err := c.Fetch(imap.SeqSetNum(1, 2), &imap.FetchOptions{
		UID:           true,
		Envelope:      true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
	}).Collect()
	if err != nil {
		t.Fatalf("FETCH ENVELOPE/BODYSTRUCTURE: %v", err)
	}
	if len(data) != 2 {
		t.Fatalf("FETCH returned %d messages, want 2", len(data))
	}
	for _, d := range data {
		if d.Envelope == nil || d.Envelope.Subject == "" {
			t.Errorf("FETCH message %d missing ENVELOPE subject: %+v", d.UID, d.Envelope)
		}
		if d.BodyStructure == nil {
			t.Errorf("FETCH message %d missing BODYSTRUCTURE", d.UID)
		}
	}
}

func TestIMAPSequenceNumbersAndSearchAfterExpunge(t *testing.T) {
	p := startProxy(t)
	c := p.dialIMAP(t)
	p.login(t, c)
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("SELECT: %v", err)
	}
	uids := inboxUIDs(t, c)
	if len(uids) != 2 {
		t.Fatalf("inboxUIDs = %v, want 2", uids)
	}
	if _, err := c.UIDExpunge(imap.UIDSetNum(uids[0])).Collect(); err != nil {
		t.Fatalf("UID EXPUNGE: %v", err)
	}

	seqRes, err := c.Search(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		t.Fatalf("SEARCH ALL: %v", err)
	}
	seqNums, ok := seqRes.All.(imap.SeqSet)
	if !ok {
		t.Fatalf("SEARCH returned %T, want imap.SeqSet", seqRes.All)
	}
	if nums, _ := seqNums.Nums(); !slices.Equal(nums, []uint32{1}) {
		t.Errorf("SEARCH ALL = %v, want sequence number 1", nums)
	}

	uidRes, err := c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		t.Fatalf("UID SEARCH ALL: %v", err)
	}
	gotUIDs, ok := uidRes.All.(imap.UIDSet)
	if !ok {
		t.Fatalf("UID SEARCH returned %T, want imap.UIDSet", uidRes.All)
	}
	if nums, _ := gotUIDs.Nums(); !slices.Equal(nums, []imap.UID{uids[1]}) {
		t.Errorf("UID SEARCH ALL = %v, want UID %v", nums, uids[1])
	}

	data, err := c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{
		RFC822Size:   true,
		InternalDate: true,
		BodySection: []*imap.FetchItemBodySection{{
			Specifier:    imap.PartSpecifierHeader,
			HeaderFields: []string{"Subject"},
		}},
	}).Collect()
	if err != nil {
		t.Fatalf("FETCH 1: %v", err)
	}
	if len(data) != 1 {
		t.Fatalf("FETCH 1 returned %d messages, want 1", len(data))
	}
	d := data[0]
	if d.RFC822Size <= 0 || d.InternalDate.IsZero() {
		t.Errorf("FETCH 1 size/date = %d/%v, want both set", d.RFC822Size, d.InternalDate)
	}
	if len(d.BodySection) != 1 || !strings.Contains(string(d.BodySection[0].Bytes), "Subject: Second message") {
		t.Errorf("FETCH 1 BODY[HEADER.FIELDS (Subject)] = %+v", d.BodySection)
	}
	if strings.Contains(string(d.BodySection[0].Bytes), "Content-Type:") {
		t.Errorf("BODY[HEADER.FIELDS] should not include MIME headers: %q", d.BodySection[0].Bytes)
	}
}

func TestIMAPFetchMultipartBodySections(t *testing.T) {
	p := startProxy(t)
	const multipart = "From: Alice <alice@example.test>\r\n" +
		"To: Bob <bob@example.test>\r\n" +
		"Subject: Multipart message\r\n" +
		"Date: Fri, 03 Jan 2025 12:00:00 +0000\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=BOUND\r\n" +
		"\r\n" +
		"--BOUND\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Part one body.\r\n" +
		"--BOUND\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n" +
		"\r\n" +
		"<p>Part two body.</p>\r\n" +
		"--BOUND--\r\n"
	p.fake.mu.Lock()
	p.fake.addMessage("msg-3", inboxID, false, []byte(multipart))
	p.fake.mu.Unlock()

	c := p.dialIMAP(t)
	p.login(t, c)
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("SELECT: %v", err)
	}
	data, err := c.Fetch(imap.UIDSetNum(3), &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{
			{Part: []int{1}},
			{Part: []int{1}, Specifier: imap.PartSpecifierMIME},
			{Part: []int{1}, Specifier: imap.PartSpecifierText},
		},
	}).Collect()
	if err != nil {
		t.Fatalf("FETCH BODY sections: %v", err)
	}
	if len(data) != 1 || len(data[0].BodySection) != 3 {
		t.Fatalf("FETCH returned %d messages with %d sections, want 1 with 3", len(data), len(data[0].BodySection))
	}
	sections := data[0].BodySection
	if !strings.Contains(string(sections[0].Bytes), "Content-Type: text/plain") ||
		!strings.Contains(string(sections[0].Bytes), "Part one body.") {
		t.Errorf("BODY[1] = %q, want part MIME header and body", sections[0].Bytes)
	}
	if !strings.Contains(string(sections[1].Bytes), "Content-Type: text/plain") ||
		strings.Contains(string(sections[1].Bytes), "Part one body.") {
		t.Errorf("BODY[1.MIME] = %q, want only MIME header", sections[1].Bytes)
	}
	if strings.Contains(string(sections[2].Bytes), "Content-Type:") ||
		!strings.Contains(string(sections[2].Bytes), "Part one body.") {
		t.Errorf("BODY[1.TEXT] = %q, want only body", sections[2].Bytes)
	}
}
