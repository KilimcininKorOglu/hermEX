package migrateops

import (
	"fmt"
	"strings"

	"hermex/internal/directory"
)

// ResolveVerifySourceFromEndpoint maps a stored MigrationEndpoint provider onto
// the corresponding Shadow Parity source kind, rejecting unsupported providers.
func ResolveVerifySourceFromEndpoint(provider string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case directory.MigrationProviderIMAPXOAUTH2, directory.MigrationKindIMAPSync:
		return directory.MigrationVerifySourceIMAP, nil
	case directory.MigrationProviderM365Graph:
		return directory.MigrationVerifySourceGraph, nil
	case directory.MigrationProviderGoogleWorkspace:
		return directory.MigrationVerifySourceGoogle, nil
	default:
		return "", fmt.Errorf("migrateops: verification does not support provider %q (allowed: imap_xoauth2, m365_graph, google_workspace)", provider)
	}
}

// BuildVerifyOptionsFromEndpoint populates IMAP, Graph, or Google verifier config
// from a decrypted MigrationEndpoint without modifying base options unexpectedly.
func BuildVerifyOptionsFromEndpoint(ep directory.MigrationEndpoint, sourceUser, oauthToken string, allowInternal bool, base VerifyOptions) (VerifyOptions, error) {
	kind, err := ResolveVerifySourceFromEndpoint(ep.Provider)
	if err != nil {
		return VerifyOptions{}, err
	}
	base.SourceKind = kind
	user := firstNonEmpty(sourceUser, ep.Username)
	switch kind {
	case directory.MigrationVerifySourceIMAP:
		return buildIMAPVerifyOpts(ep, user, oauthToken, allowInternal, base)
	case directory.MigrationVerifySourceGraph:
		return buildGraphVerifyOpts(ep, user, oauthToken, allowInternal, base)
	case directory.MigrationVerifySourceGoogle:
		return buildGoogleVerifyOpts(ep, user, oauthToken, allowInternal, base)
	default:
		return VerifyOptions{}, err
	}
}

func buildIMAPVerifyOpts(ep directory.MigrationEndpoint, user, oauthToken string, allowInternal bool, base VerifyOptions) (VerifyOptions, error) {
	tp, err := TokenProviderForEndpoint(ep, oauthToken, allowInternal)
	if err != nil && (strings.EqualFold(ep.AuthMode, directory.MigrationAuthXOAUTH2) || strings.EqualFold(ep.AuthMode, directory.MigrationAuthOAuthBearer)) {
		return VerifyOptions{}, err
	}
	port := ep.Port
	if port <= 0 {
		port = 993
	}
	tlsMode := strings.TrimSpace(ep.TLSMode)
	if tlsMode == "" {
		tlsMode = "ssl"
	}
	base.SourceRef = firstNonEmpty(base.SourceRef, ep.Host, ep.Name)
	base.IMAP = IMAPSyncConfig{
		Host:          ep.Host,
		Port:          port,
		TLSMode:       tlsMode,
		VerifyTLS:     ep.VerifyTLS,
		User:          user,
		Pass:          ep.Password,
		AuthMode:      ep.AuthMode,
		AccessToken:   oauthToken,
		TokenSource:   tp,
		FolderPrefix:  base.FolderPrefix,
		Exclude:       base.Exclude,
		AllowInternal: allowInternal,
	}
	return base, nil
}

func buildGraphVerifyOpts(ep directory.MigrationEndpoint, user, oauthToken string, allowInternal bool, base VerifyOptions) (VerifyOptions, error) {
	tp, err := TokenProviderForEndpoint(ep, oauthToken, allowInternal)
	if err != nil {
		return VerifyOptions{}, err
	}
	base.SourceRef = firstNonEmpty(base.SourceRef, ep.EndpointURL, ep.Name)
	base.Graph = GraphConfig{
		BaseURL:       firstNonEmpty(ep.EndpointURL, defaultGraphBaseURL),
		SourceUser:    user,
		TokenSource:   tp,
		VerifyTLS:     ep.VerifyTLS,
		AllowInternal: allowInternal,
	}
	return base, nil
}

func buildGoogleVerifyOpts(ep directory.MigrationEndpoint, user, oauthToken string, allowInternal bool, base VerifyOptions) (VerifyOptions, error) {
	tp, err := TokenProviderForEndpoint(ep, oauthToken, allowInternal)
	if err != nil {
		return VerifyOptions{}, err
	}
	base.SourceRef = firstNonEmpty(base.SourceRef, ep.Name, "google_workspace")
	base.Google = GoogleConfig{
		SourceUser:    user,
		TokenSource:   tp,
		VerifyTLS:     ep.VerifyTLS,
		AllowInternal: allowInternal,
	}
	return base, nil
}
