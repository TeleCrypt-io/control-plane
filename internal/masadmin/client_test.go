package masadmin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type countingBody struct {
	reader io.Reader
	read   int
	err    error
}

type masadminRoundTripFunc func(*http.Request) (*http.Response, error)

func (f masadminRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (b *countingBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.reader.Read(p)
	b.read += n
	return n, err
}

func (b *countingBody) Close() error { return nil }

type closeErrorBody struct {
	reader   io.Reader
	closeErr error
}

func (b *closeErrorBody) Read(p []byte) (int, error) { return b.reader.Read(p) }
func (b *closeErrorBody) Close() error               { return b.closeErr }

func testULID(seed string) string {
	digest := sha256.Sum256([]byte(seed))
	return "0" + strings.ToUpper(hex.EncodeToString(digest[:]))[:25]
}

func canonicalTestULID(value string) string {
	if ValidULID(value) {
		return value
	}
	return testULID(value)
}

func TestResponseErrorKeepsBoundedPayloadPrivate(t *testing.T) {
	secret := "client_secret=private"
	body := []byte(secret + strings.Repeat("x", 2<<20))
	resp := &http.Response{StatusCode: 502, Body: &countingBody{reader: bytes.NewReader(body)}}
	err := responseError("MAS test", resp)
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "502") {
		t.Fatal(err)
	}
	if resp.Body.(*countingBody).read != 1<<20 {
		t.Fatal("response was not bounded")
	}
}

func TestResponseErrorPreservesReadAndCloseFailures(t *testing.T) {
	readErr := errors.New("read failed")
	closeErr := errors.New("close failed")
	resp := &http.Response{StatusCode: 502, Body: &closeErrorBody{reader: &countingBody{reader: strings.NewReader("private"), err: readErr}, closeErr: closeErr}}
	err := responseError("MAS test", resp)
	if !errors.Is(err, readErr) || !errors.Is(err, closeErr) || strings.Contains(err.Error(), "private") {
		t.Fatal(err)
	}
}

func TestClientRejectsCrossOriginRedirects(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			calls := 0
			client := NewClient("https://mas.example", "client", "secret")
			client.httpClient.Transport = masadminRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Location": {"https://attacker.example/steal"}},
					Body:       io.NopCloser(strings.NewReader("redirect")),
					Request:    r,
				}, nil
			})
			if _, err := client.ListUsers(context.Background()); err == nil {
				t.Fatal("ListUsers unexpectedly followed redirect")
			}
			if calls != 1 {
				t.Fatalf("transport calls = %d, want 1", calls)
			}
		})
	}
}

func TestClientDoesNotUseAmbientProxy(t *testing.T) {
	client := NewClient("https://mas.example", "client", "secret")
	transport, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("client transport = %T, want *http.Transport", client.httpClient.Transport)
	}
	if transport.Proxy != nil {
		t.Fatalf("MAS admin transport proxy is enabled")
	}
}

func TestClientPreservesResponseCloseFailure(t *testing.T) {
	closeErr := errors.New("MAS response close failed")
	client := NewClient("https://mas.example", "client", "secret")
	client.cachedToken = "token"
	client.tokenExpiry = time.Now().Add(time.Hour)
	client.httpClient.Transport = masadminRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       &closeErrorBody{reader: strings.NewReader(`{"data":[]}`), closeErr: closeErr},
		}, nil
	})
	var out paginatedResponse[User]
	if err := client.get(context.Background(), "/api/admin/v1/users", &out); !errors.Is(err, closeErr) {
		t.Fatalf("MAS admin response error = %v, want close failure", err)
	}
}

func TestClientStatusDiagnosticOmitsRawBodyAndPreservesCloseFailure(t *testing.T) {
	secret := "client_secret=mas-client-secret"
	userID := testULID("diagnostic-user")
	closeErr := errors.New("close response failed for " + userID)
	client := NewClient("https://mas.example", "client", secret)
	client.cachedToken = "bearer-token"
	client.tokenExpiry = time.Now().Add(time.Hour)
	client.httpClient.Transport = masadminRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway,
			Body: &closeErrorBody{
				reader:   strings.NewReader("provider detail " + secret + " " + userID + " tail"),
				closeErr: closeErr,
			},
		}, nil
	})
	var out paginatedResponse[User]
	err := client.get(context.Background(), "/api/admin/v1/users/"+userID, &out)
	if err == nil || strings.Contains(err.Error(), secret) || !errors.Is(err, closeErr) {
		t.Fatalf("MAS admin status error = %v, want private response body and preserved close failure", err)
	}
}

func TestClientDoesNotLeakCredentialsAcrossRedirect(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var targetCalls int
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetCalls++
				if got := r.Header.Get("Authorization"); got != "" {
					t.Errorf("redirect target received Authorization %q", got)
				}
			}))
			defer target.Close()
			redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", target.URL)
				w.WriteHeader(status)
			}))
			defer redirector.Close()

			client := NewClient(redirector.URL, "client", "secret")
			req, err := http.NewRequest(http.MethodGet, redirector.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer privileged")
			if _, err := client.httpClient.Do(req); err == nil {
				t.Fatal("admin client followed redirect")
			}
			if targetCalls != 0 {
				t.Fatalf("redirect target calls = %d, want 0", targetCalls)
			}
		})
	}
}

func TestUserTransportErrorRetainsCompleteCause(t *testing.T) {
	const userIDSeed = "01JMASUSERIDRAWDATA"
	userID := testULID(userIDSeed)
	transportErr := errors.New("dial failed for " + userID + " tail")
	client := NewClient("https://mas.example", "client", "secret")
	client.httpClient.Transport = masadminRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, transportErr
	})
	var out map[string]any
	err := client.get(context.Background(), "/api/admin/v1/users/"+userID, &out)
	if err == nil || !strings.Contains(err.Error(), "dial failed for "+userID+" tail") || !errors.Is(err, transportErr) {
		t.Fatalf("GetUser error = %v, want complete raw transport cause", err)
	}
}

// fakeUser is the fakeMASAdmin server's in-memory notion of one MAS account.
type fakeUser struct {
	id        string
	username  string
	createdAt time.Time
	lockedAt  *time.Time
}

// fakeMASAdmin reproduces just enough of MAS 1.23.0's admin API — POST /oauth2/token
// (client_credentials, Basic-auth-only) and paginated account listing — to
// exercise Client's HTTP mechanics end-to-end.
type fakeMASAdmin struct {
	clientID       string
	clientSecret   string
	tokenExpiresIn int // seconds

	mu           sync.Mutex
	tokenFetches int
	users        []*fakeUser
	cycleUsers   bool
}

func newFakeMASAdmin(clientID, clientSecret string) *fakeMASAdmin {
	return &fakeMASAdmin{
		clientID:       clientID,
		clientSecret:   clientSecret,
		tokenExpiresIn: 300,
	}
}

func (f *fakeMASAdmin) addUser(id, username string, createdAt time.Time, locked bool) *fakeUser {
	u := &fakeUser{id: canonicalTestULID(id), username: username, createdAt: createdAt}
	if locked {
		t := createdAt.Add(time.Hour)
		u.lockedAt = &t
	}
	f.mu.Lock()
	f.users = append(f.users, u)
	f.mu.Unlock()
	return u
}

func (f *fakeMASAdmin) server() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", f.handleToken)
	mux.HandleFunc("GET /api/admin/v1/users", f.handleListUsers)
	mux.HandleFunc("GET /api/admin/v1/users/{id}", f.handleGetUser)
	mux.HandleFunc("GET /api/admin/v1/users/by-username/{username}", f.handleGetUser)
	mux.HandleFunc("POST /api/admin/v1/users/{id}/lock", f.handleLock)
	mux.HandleFunc("POST /api/admin/v1/users/{id}/unlock", f.handleLock)
	return httptest.NewServer(mux)
}

func (f *fakeMASAdmin) handleGetUser(w http.ResponseWriter, r *http.Request) {
	if !f.requireBearer(w, r) {
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.id != id && u.username != r.PathValue("username") {
			continue
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": fakeResource[fakeUserAttrs]{
			Type: "user", ID: u.id,
			Attributes: fakeUserAttrs{Username: u.username, CreatedAt: u.createdAt, LockedAt: u.lockedAt},
		}}) //nolint:errcheck
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (f *fakeMASAdmin) handleToken(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	if !ok || user != f.clientID || pass != f.clientSecret {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"errors":[{"title":"invalid_client"}]}`)
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"errors":[{"title":"unsupported grant_type"}]}`)
		return
	}
	if r.PostForm.Get("scope") != "urn:mas:admin" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"errors":[{"title":"unexpected scope"}]}`)
		return
	}
	// Real MAS rejects client_secret in the POST body for a client_secret_basic-registered client
	// (see client.go's package doc). Enforcing that here too catches a regression to sending
	// creds via the body instead of the Authorization header.
	if r.PostForm.Get("client_secret") != "" {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"errors":[{"title":"invalid_client: expected Basic auth, not POST body"}]}`)
		return
	}

	f.mu.Lock()
	f.tokenFetches++
	n := f.tokenFetches
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"access_token":"test-token-%d","token_type":"Bearer","expires_in":%d}`, n, f.tokenExpiresIn)
}

func (f *fakeMASAdmin) requireBearer(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer test-token-") {
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	return true
}

type fakeUserAttrs struct {
	Username      string     `json:"username"`
	CreatedAt     time.Time  `json:"created_at"`
	LockedAt      *time.Time `json:"locked_at"`
	DeactivatedAt *time.Time `json:"deactivated_at"`
}

type fakeResource[T any] struct {
	Type       string `json:"type"`
	ID         string `json:"id"`
	Attributes T      `json:"attributes"`
}

func writePage[T any](w http.ResponseWriter, data []fakeResource[T], hasNext bool) {
	resp := struct {
		Data  []fakeResource[T] `json:"data"`
		Links struct {
			Next string `json:"next,omitempty"`
		} `json:"links"`
	}{Data: data}
	if hasNext {
		resp.Links.Next = "has-more" // Client only checks presence, never parses this URL
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp) //nolint:errcheck
}

// paginate slices sorted (by id, ascending -- matching real MAS's UserFilter ordering) according
// to page[first]/page[after] query params, mirroring admin/params.rs's contract.
func paginate[T any](r *http.Request, ids []string, first int) (start, end int, hasNext bool) {
	if v := r.URL.Query().Get("page[first]"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			first = n
		}
	}
	start = 0
	if after := r.URL.Query().Get("page[after]"); after != "" {
		for i, id := range ids {
			if id == after {
				start = i + 1
				break
			}
		}
	}
	end = start + first
	if end > len(ids) {
		end = len(ids)
	}
	if start > len(ids) {
		start = len(ids)
	}
	hasNext = end < len(ids)
	return start, end, hasNext
}

func (f *fakeMASAdmin) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if !f.requireBearer(w, r) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	sorted := append([]*fakeUser(nil), f.users...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].id < sorted[j].id })
	ids := make([]string, len(sorted))
	for i, u := range sorted {
		ids[i] = u.id
	}
	if f.cycleUsers && len(sorted) > 0 {
		u := sorted[0]
		writePage(w, []fakeResource[fakeUserAttrs]{{
			Type: "user", ID: u.id,
			Attributes: fakeUserAttrs{Username: u.username, CreatedAt: u.createdAt, LockedAt: u.lockedAt},
		}}, true)
		return
	}

	start, end, hasNext := paginate[fakeUserAttrs](r, ids, 10)

	data := make([]fakeResource[fakeUserAttrs], 0, end-start)
	for _, u := range sorted[start:end] {
		data = append(data, fakeResource[fakeUserAttrs]{
			Type: "user",
			ID:   u.id,
			Attributes: fakeUserAttrs{
				Username:  u.username,
				CreatedAt: u.createdAt,
				LockedAt:  u.lockedAt,
			},
		})
	}
	writePage(w, data, hasNext)
}

func (f *fakeMASAdmin) handleLock(w http.ResponseWriter, r *http.Request) {
	if !f.requireBearer(w, r) {
		return
	}
	id := r.PathValue("id")

	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.id == id {
			if strings.HasSuffix(r.URL.Path, "/unlock") {
				u.lockedAt = nil
			} else if u.lockedAt == nil {
				now := time.Now().UTC()
				u.lockedAt = &now
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck
				"data": map[string]any{
					"type": "user",
					"id":   u.id,
					"attributes": map[string]any{
						"username":   u.username,
						"created_at": u.createdAt,
						"locked_at":  u.lockedAt,
					},
				},
			})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprintf(w, `{"errors":[{"title":"User ID %s not found"}]}`, id)
}

func TestToken_BasicAuthCachedAcrossCalls(t *testing.T) {
	fake := newFakeMASAdmin("janitor-client", "s3cr3t")
	srv := fake.server()
	defer srv.Close()

	c := NewClient(srv.URL, "janitor-client", "s3cr3t")
	ctx := context.Background()

	if _, err := c.ListUsers(ctx); err != nil {
		t.Fatalf("first ListUsers: %v", err)
	}
	if _, err := c.ListUsers(ctx); err != nil {
		t.Fatalf("second ListUsers: %v", err)
	}

	if fake.tokenFetches != 1 {
		t.Errorf("tokenFetches = %d, want 1 (token should be cached across calls)", fake.tokenFetches)
	}
}

func TestToken_RefetchesNearExpiry(t *testing.T) {
	fake := newFakeMASAdmin("janitor-client", "s3cr3t")
	fake.tokenExpiresIn = 1 // well under tokenSafetyMargin, forces a refetch every call
	srv := fake.server()
	defer srv.Close()

	c := NewClient(srv.URL, "janitor-client", "s3cr3t")
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if _, err := c.ListUsers(ctx); err != nil {
			t.Fatalf("ListUsers call %d: %v", i, err)
		}
	}

	if fake.tokenFetches != 3 {
		t.Errorf("tokenFetches = %d, want 3 (a ~1s-TTL token should be refetched every call)", fake.tokenFetches)
	}
}

func TestToken_WrongCredentialsFails(t *testing.T) {
	fake := newFakeMASAdmin("janitor-client", "s3cr3t")
	srv := fake.server()
	defer srv.Close()

	c := NewClient(srv.URL, "janitor-client", "wrong-secret")
	if _, err := c.ListUsers(context.Background()); err == nil {
		t.Fatal("expected an error with the wrong client secret")
	}
}

func TestListUsers_Pagination(t *testing.T) {
	fake := newFakeMASAdmin("janitor-client", "s3cr3t")
	srv := fake.server()
	defer srv.Close()

	const n = 2*listPageSize + 7 // forces three pages at the client's fixed page size
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		fake.addUser(fmt.Sprintf("user-%05d", i), fmt.Sprintf("agent%05d", i), base.Add(time.Duration(i)*time.Minute), false)
	}

	c := NewClient(srv.URL, "janitor-client", "s3cr3t")
	got, err := c.ListUsers(context.Background())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(got) != n {
		t.Fatalf("got %d users, want %d", len(got), n)
	}

	seen := make(map[string]bool, n)
	for _, u := range got {
		seen[u.ID] = true
	}
	if len(seen) != n {
		t.Fatalf("got %d distinct user IDs, want %d (pagination must not duplicate or drop)", len(seen), n)
	}
}

func TestListUsers_RejectsCursorCycle(t *testing.T) {
	fake := newFakeMASAdmin("janitor-client", "s3cr3t")
	fake.cycleUsers = true
	fake.addUser("user-1", "agent", time.Now(), false)
	srv := fake.server()
	defer srv.Close()

	c := NewClient(srv.URL, "janitor-client", "s3cr3t")
	if _, err := c.ListUsers(context.Background()); err == nil || !strings.Contains(err.Error(), "cursor") {
		t.Fatalf("ListUsers error = %v, want cursor-cycle rejection", err)
	}
}

func TestMASFieldValidationRejectsAmbiguousIdentitiesAndOversizedTokens(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		max   int
		want  bool
	}{
		{name: "empty", value: "", max: maxMASIdentifierBytes, want: false},
		{name: "whitespace", value: "user id", max: maxMASIdentifierBytes, want: false},
		{name: "control", value: "user\n", max: maxMASIdentifierBytes, want: false},
		{name: "oversized", value: strings.Repeat("x", maxMASTokenBytes+1), max: maxMASTokenBytes, want: false},
		{name: "normal", value: "user-01", max: maxMASIdentifierBytes, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validMASField(test.value, test.max); got != test.want {
				t.Fatalf("validMASField(%q, %d) = %t, want %t", test.value, test.max, got, test.want)
			}
		})
	}
}

func TestMASIdentityValidationRequiresCanonicalULIDsAndUsernames(t *testing.T) {
	validID := testULID("valid-user")
	for _, test := range []struct {
		name  string
		value string
		valid bool
	}{
		{name: "canonical ULID", value: validID, valid: true},
		{name: "lowercase ULID", value: strings.ToLower(validID), valid: false},
		{name: "short ID", value: validID[:25], valid: false},
		{name: "overflowing ULID", value: "8" + validID[1:], valid: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ValidULID(test.value); got != test.valid {
				t.Fatalf("ValidULID(%q) = %t, want %t", test.value, got, test.valid)
			}
		})
	}
	for _, test := range []struct {
		name  string
		value string
		valid bool
	}{
		{name: "canonical username", value: "agent_01", valid: true},
		{name: "canonical plus username", value: "agent+01", valid: true},
		{name: "uppercase username", value: "Agent", valid: false},
		{name: "remote username", value: "agent:remote", valid: false},
		{name: "whitespace username", value: "agent name", valid: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validMASUsername(test.value); got != test.valid {
				t.Fatalf("validMASUsername(%q) = %t, want %t", test.value, got, test.valid)
			}
		})
	}
}

func TestValidMXIDBoundsTheCompleteIdentity(t *testing.T) {
	serverName := "stage.telecrypt.io"
	if !ValidMXID(strings.Repeat("a", 255-len("@:"+serverName)), serverName) {
		t.Fatal("ValidMXID rejected the exact 255-byte identity boundary")
	}
	if ValidMXID(strings.Repeat("a", 256-len("@:"+serverName)), serverName) {
		t.Fatal("ValidMXID accepted an oversized complete identity")
	}
	if ValidMXID("agent+01", "") {
		t.Fatal("ValidMXID accepted an empty server name")
	}
}

func TestGetUserByUsernameLockAndUnlock(t *testing.T) {
	const ulid = "01J00000000000000000000099"
	locked := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/oauth2/token":
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/v1/users/by-username/alice":
			_, _ = w.Write([]byte(`{"data":{"id":"` + ulid + `","attributes":{"username":"alice","created_at":"2026-12-01T00:00:00Z","locked_at":null}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/admin/v1/users/"+ulid+"/lock":
			locked = true
			_, _ = w.Write([]byte(`{"data":{"id":"` + ulid + `","attributes":{"username":"alice","created_at":"2026-12-01T00:00:00Z","locked_at":"2026-12-24T00:00:00Z"}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/admin/v1/users/"+ulid+"/unlock":
			locked = false
			_, _ = w.Write([]byte(`{"data":{"id":"` + ulid + `","attributes":{"username":"alice","created_at":"2026-12-01T00:00:00Z","locked_at":null}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "01J00000000000000000000000", "secret")
	user, err := c.GetUserByUsername(context.Background(), "alice")
	if err != nil || user.ID != ulid || user.Username != "alice" {
		t.Fatalf("GetUserByUsername = %+v, %v", user, err)
	}
	if err := c.LockUser(context.Background(), ulid); err != nil || !locked {
		t.Fatalf("LockUser err=%v locked=%v", err, locked)
	}
	if err := c.UnlockUser(context.Background(), ulid); err != nil || locked {
		t.Fatalf("UnlockUser err=%v locked=%v", err, locked)
	}
}

func TestListUserEmailsPaginatesAndValidates(t *testing.T) {
	const ulid = "01J00000000000000000000098"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/oauth2/token":
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/v1/user-emails":
			if r.URL.Query().Get("filter[user]") != ulid {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			after := r.URL.Query().Get("page[after]")
			if after == "" {
				_, _ = w.Write([]byte(`{"data":[{"id":"01J00000000000000000000101","attributes":{"email":"first@example.com"}}],"meta":{"count":2},"links":{"next":"/api/admin/v1/user-emails?page[after]=01J00000000000000000000101"}}`))
				return
			}
			if after == "01J00000000000000000000101" {
				_, _ = w.Write([]byte(`{"data":[{"id":"01J00000000000000000000102","attributes":{"email":"second@example.com"}}],"meta":{"count":2},"links":{}}`))
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "01J00000000000000000000000", "secret")
	emails, err := c.ListUserEmails(context.Background(), ulid)
	if err != nil {
		t.Fatalf("ListUserEmails: %v", err)
	}
	if len(emails) != 2 || emails[0] != "first@example.com" || emails[1] != "second@example.com" {
		t.Fatalf("emails = %v, want [first@example.com second@example.com]", emails)
	}
	if _, err := c.ListUserEmails(context.Background(), "bad-id"); err == nil {
		t.Fatal("expected invalid ULID error")
	}
}
