package dashboard

import (
	"embed"
	_ "embed"
	"fmt"

	"go.lumeweb.com/portal-plugin-dashboard/build"
	pluginCore "go.lumeweb.com/portal-plugin-dashboard/core"
	"go.lumeweb.com/portal-plugin-dashboard/internal"
	"go.lumeweb.com/portal-plugin-dashboard/internal/api"
	pluginConfig "go.lumeweb.com/portal-plugin-dashboard/internal/config"
	"go.lumeweb.com/portal-plugin-dashboard/internal/db/migrations"
	"go.lumeweb.com/portal-plugin-dashboard/internal/db/models"
	"go.lumeweb.com/portal-plugin-dashboard/internal/keyidentity"
	"go.lumeweb.com/portal-plugin-dashboard/internal/provider"
	apiKeyService "go.lumeweb.com/portal-plugin-dashboard/internal/service/api_key"
	authRequestService "go.lumeweb.com/portal-plugin-dashboard/internal/service/authrequest"
	socialProviderService "go.lumeweb.com/portal-plugin-dashboard/internal/service/social_provider"
	"go.lumeweb.com/portal/core"
	"go.lumeweb.com/portal/service"
	"go.lumeweb.com/web/go/portal-plugin-dashboard"
)

//go:embed templates/*
var mailerTemplates embed.FS

type APIConfig = pluginConfig.APIConfig

func GetPluginInfo() core.PluginInfo {
	templates, err := service.MailerTemplatesFromEmbed(&mailerTemplates, "")
	if err != nil {
		panic(err)
	}

	return core.PluginInfo{
		ID:      internal.PLUGIN_NAME,
		Version: build.GetInfo(),
		Depends: []string{"core"},
		KeyIdentityHandlers: []core.KeyIdentityHandlerRegistration{
			keyidentity.EthereumHandlerRegistration(),
			keyidentity.SolanaHandlerRegistration(),
		},
		Meta: func(ctx core.Context, builder core.PortalMetaBuilder) error {
			pluginCfg := ctx.Config().GetAPI(internal.PLUGIN_NAME).(*pluginConfig.APIConfig)

			// Get the plugin builder for the dashboard plugin using the new Plugin method
			pluginBuilder, err := builder.Plugin(internal.PLUGIN_NAME)
			if err != nil {
				return fmt.Errorf("failed to get plugin meta builder for dashboard: %w", err)
			}

			if pluginCfg.SocialLogin.Enabled {
				builder.AddFeatureFlag("social_login", true)
				pluginBuilder.AddMeta("social_providers", provider.EnabledProviders())
			}

			if keyTypes := core.ListKeyIdentityTypes(); len(keyTypes) > 0 && pluginCfg.WalletLogin.Enabled {
				builder.AddFeatureFlag("wallet_login", true)
				pluginBuilder.AddMeta("key_identity_types", keyTypes)
			}

			pluginBuilder.AddMeta("subdomain", pluginCfg.Subdomain)
			pluginBuilder.AddMeta("themes", pluginCfg.Themes)
			return nil
		},
		API: func() (core.API, []core.ContextBuilderOption, error) {
			return api.NewAPI()
		},
		Services: func() ([]core.ServiceInfo, error) {
			return []core.ServiceInfo{
				{
					ID: pluginCore.API_KEY_SERVICE,
					Factory: func() (core.Service, []core.ContextBuilderOption, error) {
						return apiKeyService.NewAPIKeyService()
					},
					Metrics: apiKeyService.GetCollectors(),
					Depends: []string{core.USER_SERVICE, core.AUTH_SERVICE},
				},
				{
					ID: pluginCore.SOCIAL_PROVIDER_SERVICE,
					Factory: func() (core.Service, []core.ContextBuilderOption, error) {
						return socialProviderService.NewSocialProviderService()
					},
					Depends: []string{core.USER_SERVICE},
				},
				{
					ID: authRequestService.ServiceID,
					Factory: func() (core.Service, []core.ContextBuilderOption, error) {
						return authRequestService.NewService()
					},
					Depends: []string{core.USER_SERVICE, core.AUTH_SERVICE},
				},
			}, nil
		},
		Models: []any{
			&models.APIKey{},
			&models.SocialProviderConfig{},
		},

		APIExtensions: func(ctx core.Context) ([]core.APIExtensionFactory, error) {
			return []core.APIExtensionFactory{
				api.NewAdminExtension(),
			}, nil
		},

		Migrations: core.DBMigration{
			core.DB_TYPE_MYSQL:  migrations.GetMySQL(),
			core.DB_TYPE_SQLITE: migrations.GetSQLite(),
		},
		MailerTemplates: templates,
		WebBundles:      core.NewWebBundles(core.NewWebBundle(portal_plugin_dashboard.GetFS(), core.WithWebBundleTargetApps("dashboard"))),
	}
}

func init() {
	core.RegisterPlugin(GetPluginInfo())
}
