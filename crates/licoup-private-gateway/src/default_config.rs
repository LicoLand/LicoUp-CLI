//! The provider boundaries the Gateway Runtime starts with.
//!
//! The runtime owns this format: it is the program that reads the configuration
//! and routes requests through it, so the shape of a fresh one is declared here
//! rather than in the client that writes the file. The client's service manager
//! calls this to materialize the same document the runtime would materialize for
//! itself, so a Gateway started by the app and a Gateway started by the login
//! item are the same Gateway.

use crate::credential::LlmApiKeyProvider;
use crate::model::llm_gateway::{
    CredentialStyle, GatewayConfig, GatewayProvider, UpstreamProtocol,
};

/// The fixed provider boundaries of a Gateway that has never been configured.
///
/// Model inventory is fetched from each provider with the live authorized
/// credential and is never baked into this document.
pub fn default_config() -> GatewayConfig {
    let providers = vec![
        GatewayProvider {
            id: "kimi".to_owned(),
            base_url: "https://api.moonshot.cn/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Kimi,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "deepseek".to_owned(),
            base_url: "https://api.deepseek.com/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::DeepSeek,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "kilo".to_owned(),
            base_url: "https://api.kilo.ai/api/gateway".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Kilo,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "openai".to_owned(),
            base_url: "https://api.openai.com/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::OpenAi,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "anthropic".to_owned(),
            base_url: "https://api.anthropic.com".to_owned(),
            protocol: UpstreamProtocol::AnthropicMessages,
            credential_provider: LlmApiKeyProvider::Anthropic,
            credential_style: CredentialStyle::XApiKey,
        },
        GatewayProvider {
            id: "google".to_owned(),
            base_url: "https://generativelanguage.googleapis.com/v1beta/openai".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Google,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "xai".to_owned(),
            base_url: "https://api.x.ai/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Xai,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "mistral".to_owned(),
            base_url: "https://api.mistral.ai/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Mistral,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "zai".to_owned(),
            base_url: "https://api.z.ai/api/paas/v4".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Zai,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "qwen".to_owned(),
            base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Qwen,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "minimax".to_owned(),
            base_url: "https://api.minimax.io/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::MiniMax,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "cohere".to_owned(),
            base_url: "https://api.cohere.com/compatibility/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Cohere,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "stepfun".to_owned(),
            base_url: "https://api.stepfun.ai/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::StepFun,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "xiaomi".to_owned(),
            base_url: "https://api.xiaomimimo.com/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Xiaomi,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "upstage".to_owned(),
            base_url: "https://api.upstage.ai/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Upstage,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "perplexity".to_owned(),
            base_url: "https://api.perplexity.ai".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Perplexity,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "nova".to_owned(),
            base_url: "https://api.nova.amazon.com/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Nova,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "baidu".to_owned(),
            base_url: "https://qianfan.baidubce.com/v2".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Baidu,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "volcengine".to_owned(),
            base_url: "https://ark.cn-beijing.volces.com/api/v3".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Volcengine,
            credential_style: CredentialStyle::Bearer,
        },
        GatewayProvider {
            id: "tencent".to_owned(),
            base_url: "https://tokenhub-intl.tencentmaas.com/v1".to_owned(),
            protocol: UpstreamProtocol::OpenAiChatCompletions,
            credential_provider: LlmApiKeyProvider::Tencent,
            credential_style: CredentialStyle::Bearer,
        },
    ];
    GatewayConfig {
        schema_version: 1,
        providers,
        routes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::llm_gateway::CompiledGateway;

    #[test]
    fn the_default_provider_boundaries_compile() {
        let config = default_config();
        let text = serde_json::to_string_pretty(&config).unwrap();
        let parsed: GatewayConfig = serde_json::from_str(&text).unwrap();
        CompiledGateway::compile(parsed).unwrap();
        assert_eq!(config.providers.len(), LlmApiKeyProvider::ALL.len());
        assert!(config.routes.is_empty());
        assert!(text.contains("\"credentialProvider\": \"kimi\""));
        assert!(text.contains("\"credentialProvider\": \"kilo\""));
        assert!(!text.contains("requestedModel"));
        assert!(!text.contains("upstreamModel"));
        assert!(text.contains("\"baseUrl\": \"https://api.kilo.ai/api/gateway\""));
        assert!(text.contains("\"protocol\": \"open_ai_chat_completions\""));
    }

    #[test]
    fn zai_replaces_zhipu_while_the_legacy_id_still_resolves() {
        assert_eq!(LlmApiKeyProvider::ALL.len(), 20);
        assert_eq!(LlmApiKeyProvider::Zai.as_str(), "zai");
        assert_eq!(LlmApiKeyProvider::Zai.display_name(), "Z.ai");
        let legacy: LlmApiKeyProvider = serde_json::from_str("\"zhipu\"").unwrap();
        assert_eq!(legacy, LlmApiKeyProvider::Zai);
        assert_eq!(legacy.display_name(), "Z.ai");
        assert_eq!(
            credential_lease::CredentialKind::from_str("zhipu"),
            Some(LlmApiKeyProvider::Zai)
        );
        assert_eq!(
            credential_lease::CredentialKind::from_str("zai"),
            Some(LlmApiKeyProvider::Zai)
        );
        assert_eq!(LlmApiKeyProvider::ALL[0], LlmApiKeyProvider::Kimi);
        assert_eq!(LlmApiKeyProvider::ALL[1], LlmApiKeyProvider::DeepSeek);
        assert_eq!(LlmApiKeyProvider::ALL[2], LlmApiKeyProvider::Kilo);
        let config = default_config();
        assert_eq!(config.providers.len(), 20);
        assert_eq!(config.providers[0].id, "kimi");
        assert_eq!(config.providers[1].id, "deepseek");
        assert_eq!(config.providers[2].id, "kilo");
        let zai = config
            .providers
            .iter()
            .find(|provider| provider.id == "zai")
            .expect("zai provider boundary");
        assert_eq!(zai.base_url, "https://api.z.ai/api/paas/v4");
        assert!(!serde_json::to_string(&config).unwrap().contains("zhipu"));
    }
}
