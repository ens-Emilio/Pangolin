//! Email Alias Providers (#32): SimpleLogin, AnonAddy (addy.io), and DuckDuckGo Email Protection.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AliasProvider {
    SimpleLogin,
    AnonAddy,
    DuckDuckGo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliasRequestSpec {
    pub url: String,
    pub method: String,
    pub auth_header_name: String,
    pub auth_header_value: String,
    pub body_json: String,
}

/// Builds the authenticated HTTP request specification for creating a new email alias.
pub fn build_alias_request(
    provider: &AliasProvider,
    api_key: &str,
    note: Option<&str>,
) -> AliasRequestSpec {
    let note_str = note.unwrap_or("Created by Pangolin Vault");
    match provider {
        AliasProvider::SimpleLogin => AliasRequestSpec {
            url: "https://app.simplelogin.io/api/alias/random/new".to_string(),
            method: "POST".to_string(),
            auth_header_name: "Authentication".to_string(),
            auth_header_value: api_key.to_string(),
            body_json: serde_json::json!({ "note": note_str }).to_string(),
        },
        AliasProvider::AnonAddy => AliasRequestSpec {
            url: "https://app.addy.io/api/v1/aliases".to_string(),
            method: "POST".to_string(),
            auth_header_name: "Authorization".to_string(),
            auth_header_value: format!("Bearer {}", api_key),
            body_json: serde_json::json!({ "description": note_str }).to_string(),
        },
        AliasProvider::DuckDuckGo => AliasRequestSpec {
            url: "https://quack.duckduckgo.com/api/email/addresses".to_string(),
            method: "POST".to_string(),
            auth_header_name: "Authorization".to_string(),
            auth_header_value: format!("Bearer {}", api_key),
            body_json: "{}".to_string(),
        },
    }
}

/// Extracts the generated alias email from each provider's JSON response.
pub fn parse_alias_response(provider: &AliasProvider, json_body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json_body).ok()?;
    match provider {
        AliasProvider::SimpleLogin => v.get("email")?.as_str().map(String::from),
        AliasProvider::AnonAddy => v.get("data")?.get("email")?.as_str().map(String::from),
        AliasProvider::DuckDuckGo => v
            .get("address")?
            .as_str()
            .map(|a| format!("{}@duck.com", a)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alias_request_and_response_parsing() {
        let sl = build_alias_request(&AliasProvider::SimpleLogin, "sl-key", Some("GitHub"));
        assert!(sl.url.contains("simplelogin.io"));
        assert_eq!(
            parse_alias_response(&AliasProvider::SimpleLogin, r#"{"email":"abc@slmail.me"}"#),
            Some("abc@slmail.me".to_string())
        );

        let aa = build_alias_request(&AliasProvider::AnonAddy, "aa-key", None);
        assert!(aa.auth_header_value.starts_with("Bearer "));
        assert_eq!(
            parse_alias_response(
                &AliasProvider::AnonAddy,
                r#"{"data":{"email":"xyz@anonaddy.com"}}"#
            ),
            Some("xyz@anonaddy.com".to_string())
        );

        assert_eq!(
            parse_alias_response(&AliasProvider::DuckDuckGo, r#"{"address":"pangolin42"}"#),
            Some("pangolin42@duck.com".to_string())
        );
    }
}
