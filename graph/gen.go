package graph

// https://aka.ms/get/kiota/latest/linux-x64.zip

//go:generate sh -c "[ -s graph-mail.openapi.yaml ] || { [ -s openapi.yaml ] || curl -L https://aka.ms/graph/v1.0/openapi.yaml -o openapi.yaml; go run ./graph-oas-reducer -include-users-list -drop-discriminators -in openapi.yaml -out graph-mail.openapi.yaml; }"
//go:generate mkdir -p msgraph
//go:generate go tool oapi-codegen -generate types,client -o msgraph/msgraph.gen.go -package msgraph graph-mail.openapi.yaml
// go : generate nix-shell -p icu.dev --run "go tool openapi-generator-cli kiota generate --openapi graph-mail.openapi.yaml --language Go -o msgraph -b --clean-output -n github.com/tgulacsi/imapclient/graph/msgraph"
