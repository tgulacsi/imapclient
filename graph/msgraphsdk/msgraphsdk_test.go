package msgraphsdk

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
)

type staticCredential struct{}

func (staticCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "test-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestNewGraphServiceClientWithCredentials(t *testing.T) {
	client, err := NewGraphServiceClientWithCredentials(staticCredential{}, nil)
	if err != nil {
		t.Fatalf("NewGraphServiceClientWithCredentials: %v", err)
	}

	adapter := client.GetAdapter()
	if adapter == nil {
		t.Fatal("GetAdapter() = nil")
	}
	if got, want := adapter.GetBaseUrl(), "https://graph.microsoft.com/v1.0"; got != want {
		t.Errorf("base URL = %q, want %q", got, want)
	}
	if client.Me() == nil {
		t.Error("Me() = nil")
	}
	if client.Users() == nil {
		t.Error("Users() = nil")
	}
}

func TestNewGraphServiceClientWithCredentialsNilCredential(t *testing.T) {
	if _, err := NewGraphServiceClientWithCredentials(nil, nil); err == nil {
		t.Fatal("nil credential accepted")
	}
}

func TestMeUsesMeEndpoint(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"me-id","displayName":"Me"}`)
	}))
	defer srv.Close()

	client, err := NewGraphServiceClientWithCredentialsAndHosts(staticCredential{}, nil, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("NewGraphServiceClientWithCredentialsAndHosts: %v", err)
	}
	client.GetAdapter().SetBaseUrl(srv.URL)

	user, err := client.Me().Get(context.Background(), nil)
	if err != nil {
		t.Fatalf("Me().Get: %v", err)
	}
	if got, want := gotPath, "/me"; got != want {
		t.Errorf("request path = %q, want %q", got, want)
	}
	if id := user.GetId(); id == nil || *id != "me-id" {
		t.Errorf("user id = %v, want me-id", id)
	}
}
