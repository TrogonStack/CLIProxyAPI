package musecode

import (
	"sort"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

func modelRouteFromInfo(provider string, pInfo *registry.ModelInfo) ModelRoute {
	return ModelRoute{
		Provider:                  provider,
		MetadataModelID:           pInfo.MetadataModelID,
		Created:                   pInfo.Created,
		OwnedBy:                   pInfo.OwnedBy,
		Type:                      pInfo.Type,
		DisplayName:               pInfo.DisplayName,
		Description:               pInfo.Description,
		ContextLength:             pInfo.ContextLength,
		MaxContextLength:          pInfo.MaxContextLength,
		MaxCompletionTokens:       pInfo.MaxCompletionTokens,
		InputTokenLimit:           pInfo.InputTokenLimit,
		OutputTokenLimit:          pInfo.OutputTokenLimit,
		Thinking:                  pInfo.Thinking,
		ExplicitThinking:          pInfo.ExplicitThinking,
		SupportedInputModalities:  append([]string(nil), pInfo.SupportedInputModalities...),
		ExplicitInputModalities:   pInfo.ExplicitInputModalities,
		SupportedOutputModalities: append([]string(nil), pInfo.SupportedOutputModalities...),
		HasOutputModalities:       len(pInfo.SupportedOutputModalities) > 0,
	}
}

// ModelInputsForClients is ModelInputsFromGlobalRegistry limited to the given clients:
// models, metadata and provider routes all come from those clients, so a credential
// outside the set never shapes the capabilities a bound key sees.
func ModelInputsForClients(reg *registry.ModelRegistry, clientIDs map[string]struct{}) []ModelInput {
	if reg == nil {
		return nil
	}
	inputs := ModelInputsFromRegistry(reg.GetAvailableModelInfosForClients(clientIDs))
	byProvider := reg.GetAvailableModelInfosByProviderForClients(clientIDs)
	for i := range inputs {
		infos := byProvider[inputs[i].ID]
		if len(infos) == 0 {
			continue
		}
		providers := make([]string, 0, len(infos))
		for provider := range infos {
			providers = append(providers, provider)
		}
		sort.Strings(providers)
		routes := make([]ModelRoute, 0, len(providers))
		for _, provider := range providers {
			routes = append(routes, modelRouteFromInfo(provider, infos[provider]))
		}
		inputs[i].Routes = routes
	}
	return inputs
}

// modelInputsForAllowedAuths builds the catalog from the credentials a bound client key
// may use only; models, capabilities and routes of every other credential stay out.
func (h *Handler) modelInputsForAllowedAuths(refs []string, emails *sdkaccess.EmailBinding) []ModelInput {
	if h == nil || h.authManager == nil {
		return nil
	}
	return ModelInputsForClients(registry.GetGlobalRegistry(), h.authManager.AllowedAuthIDsFor(refs, emails))
}
