package graph

//go:generate sh -c "[ -s graph-mail.openapi.yaml ] || { [ -s openapi.yaml ] || curl -L https://aka.ms/graph/v1.0/openapi.yaml -o openapi.yaml; go run ./graph-oas-reducer -include-users-list -drop-discriminators -simplify-anyof -keep-schemas microsoft.graph.fileAttachment -in openapi.yaml -out graph-mail.openapi.yaml; }"
// go : generate env go tool oapi-codegen -generate types,client -o msgraph/msgraph.gen.go -package msgraph graph-mail.openapi.yaml
//go:generate env DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 go tool openapi-generator-cli kiota generate --openapi graph-mail.openapi.yaml --language Go -o msgraph -b --clean-output -n github.com/tgulacsi/imapclient/graph/msgraph
