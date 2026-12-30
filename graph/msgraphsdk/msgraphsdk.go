// Package msgraphsdk is a hand-written shim that gives the Kiota-generated
// client in graph/msgraph the same entry points as the official Microsoft Graph
// SDK (github.com/microsoftgraph/msgraph-sdk-go).
//
// It lives outside graph/msgraph on purpose: graph/msgraph is regenerated with
// `kiota generate --clean-output`, while everything here survives.
//
// The shim expects the default generated client name (ApiClient). Keep using
// `kiota generate` without --class-name.
package msgraphsdk

import (
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/microsoft/kiota-abstractions-go"
	"github.com/microsoft/kiota-abstractions-go/store"
	msgraphcore "github.com/microsoftgraph/msgraph-sdk-go-core"
	msgraphauth "github.com/microsoftgraph/msgraph-sdk-go-core/authentication"

	"github.com/tgulacsi/imapclient/graph/msgraph"
	graphusers "github.com/tgulacsi/imapclient/graph/msgraph/users"
)

// Version is reported in the SdkVersion telemetry header.
const Version = "0.1.0"

// clientOptions mirrors the one in the official Graph SDK. Graph v1 does not
// include the service version in the telemetry header.
var clientOptions = msgraphcore.GraphClientOptions{
	GraphServiceVersion:        "",
	GraphServiceLibraryVersion: Version,
}

// defaultValidHosts mirrors the official SDK's allowed token audiences.
var defaultValidHosts = []string{
	"graph.microsoft.com",
	"graph.microsoft.us",
	"dod-graph.microsoft.us",
	"graph.microsoft.de",
	"microsoftgraph.chinacloudapi.cn",
	"canary.graph.microsoft.com",
}

// GraphServiceClient is the entry point of the SDK, mirroring
// msgraph-sdk-go's GraphServiceClient.
type GraphServiceClient struct {
	*msgraph.ApiClient
}

// NewGraphServiceClient instantiates a new GraphServiceClient with the given
// request adapter.
func NewGraphServiceClient(adapter abstractions.RequestAdapter) *GraphServiceClient {
	return &GraphServiceClient{
		ApiClient: msgraph.NewApiClient(adapter, store.BackingStoreFactoryInstance),
	}
}

// GetAdapter returns the client's request adapter.
func (c *GraphServiceClient) GetAdapter() abstractions.RequestAdapter {
	return c.ApiClient.RequestAdapter
}

// Me provides operations to manage the signed-in user. The official SDK
// implements /me as /users/{user-id} with a sentinel id that its middleware
// rewrites to /me; do the same here so the return type matches Users().ByUserId.
func (c *GraphServiceClient) Me() *graphusers.UserItemRequestBuilder {
	pathParameters := make(map[string]string, len(c.ApiClient.PathParameters)+1)
	for k, v := range c.ApiClient.PathParameters {
		pathParameters[k] = v
	}
	pathParameters["user%2Did"] = "me-token-to-replace"
	return graphusers.NewUserItemRequestBuilderInternal(pathParameters, c.ApiClient.RequestAdapter)
}

// GetDefaultClientOptions returns the default client options, matching the
// official SDK's helper.
func GetDefaultClientOptions() msgraphcore.GraphClientOptions {
	return clientOptions
}

// NewGraphServiceClientWithCredentials instantiates a new GraphServiceClient
// with the provided credentials and scopes.
func NewGraphServiceClientWithCredentials(credential azcore.TokenCredential, scopes []string) (*GraphServiceClient, error) {
	return NewGraphServiceClientWithCredentialsAndHosts(credential, scopes, nil)
}

// NewGraphServiceClientWithCredentialsAndHosts instantiates a new
// GraphServiceClient with the provided credentials, scopes and valid hosts.
func NewGraphServiceClientWithCredentialsAndHosts(credential azcore.TokenCredential, scopes []string, validHosts []string) (*GraphServiceClient, error) {
	if credential == nil {
		return nil, errors.New("credential cannot be nil")
	}
	if len(validHosts) == 0 {
		validHosts = defaultValidHosts
	}
	if len(scopes) == 0 {
		scopes = []string{"https://graph.microsoft.com/.default"}
	}

	auth, err := msgraphauth.NewAzureIdentityAuthenticationProviderWithScopesAndValidHosts(credential, scopes, validHosts)
	if err != nil {
		return nil, err
	}
	adapter, err := msgraphcore.NewGraphRequestAdapterBase(auth, clientOptions)
	if err != nil {
		return nil, err
	}
	return NewGraphServiceClient(adapter), nil
}

// NewGraphServiceClientWithCredentialsAndBaseURL instantiates a new
// GraphServiceClient pointed at baseURL, allowing that host to receive tokens.
func NewGraphServiceClientWithCredentialsAndBaseURL(credential azcore.TokenCredential, scopes []string, baseURL string) (*GraphServiceClient, error) {
	if baseURL == "" {
		return NewGraphServiceClientWithCredentials(credential, scopes)
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse baseURL %q: %w", baseURL, err)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("baseURL %q has no host", baseURL)
	}
	client, err := NewGraphServiceClientWithCredentialsAndHosts(
		credential, scopes, append(slices.Clone(defaultValidHosts), u.Hostname()),
	)
	if err != nil {
		return nil, err
	}
	client.GetAdapter().SetBaseUrl(baseURL)
	return client, nil
}
